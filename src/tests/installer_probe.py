#!/usr/bin/env python3
"""NakedSB 安装/卸载只读探针。

设计约束：
  - 只读：绝不修改 src/module，也绝不读写 /data/adb
  - 全部动作发生在 tempfile 临时目录里：先把 src/module 复制出来，再把副本里的
    /data/adb/sing-box 与 /data/adb/modules/NakedSB 两个字面路径替换成本地临时路径
  - KernelSU / APATCH / Magisk 提供的函数（abort/ui_print/set_perm/getprop）由本地 mock 提供
  - manager 用桩脚本替代，只记录收到的参数，不启动任何真实进程

用法：
  python3 src/tests/installer_probe.py [--keep]
  NAKEDSB_ROOT=/path/to/repo python3 src/tests/installer_probe.py
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

DATA_PATH = '/data/adb/sing-box'
MOD_PATH = '/data/adb/modules/NakedSB'
VERSION = 'v0.3.11'
VERSION_CODE = '311'
OWNER = '.nakedsb-owner'
# 旧版本目录标识：旧目录不迁移，只验证它不会被当成 NakedSB 目录处理
LEGACY_OWNER = '.' + 'fux' + 'isb-owner'
# 旧命名字面量（同样按片段拼接，避免在源码里出现旧 ID）
LEGACY_IDS = ('fux' + 'isb', 'fux' + 'i', '小米')

RESULTS = []


def check(name, cond, detail=''):
    if cond:
        RESULTS.append((True, name, ''))
        print(f'PASS  {name}')
    else:
        RESULTS.append((False, name, detail))
        print(f'FAIL  {name}  {detail}')


def find_root():
    cands = [os.environ.get('NAKEDSB_ROOT'), Path(__file__).resolve().parents[2]]
    for cand in cands:
        if not cand:
            continue
        p = Path(cand)
        if (p / 'src' / 'module' / 'customize.sh').is_file() and (p / 'src' / 'package.py').is_file():
            return p.resolve()
    raise SystemExit('installer_probe: 找不到 NakedSB 源码根目录，请设置 NAKEDSB_ROOT')


def tree_hash(path: Path) -> dict:
    out = {}
    for p in sorted(path.rglob('*')):
        rel = p.relative_to(path).as_posix()
        if p.is_symlink():
            out[rel] = 'symlink:' + os.readlink(p)
        elif p.is_dir():
            out[rel] = 'dir'
        else:
            out[rel] = hashlib.sha256(p.read_bytes()).hexdigest() + f':{stat.S_IMODE(p.stat().st_mode):04o}'
    return out


def snapshot(base: Path) -> dict:
    out = {}
    for p in sorted(base.rglob('*')):
        rel = p.relative_to(base).as_posix()
        if p.is_dir():
            out[rel] = 'dir'
        else:
            out[rel] = hashlib.sha256(p.read_bytes()).hexdigest() + f':{stat.S_IMODE(p.stat().st_mode):04o}'
    return out


BINARY_MAGICS = (b'\x7fELF', b'MZ', b'\xcf\xfa\xed\xfe', b'\xfe\xed\xfa\xcf', b'\xca\xfe\xba\xbe')


def looks_binary(data: bytes) -> bool:
    return any(data.startswith(m) for m in BINARY_MAGICS)


def mode_of(path: Path) -> int:
    """取权限位；路径不存在时返回 -1（让断言失败而不是抛异常）。"""
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return -1


KSU_PRELUDE = """KSU=true
getprop(){ case "$1" in ro.product.cpu.abi) echo arm64-v8a;; ro.product.device) echo probe;; *) echo "";; esac; }
abort(){ printf 'abort: %s\\n' "$1" >&2; exit 1; }
ui_print(){ printf '%s\\n' "$1"; }
set_perm(){ _t=$1; shift; chmod "$3" "$_t" || exit 1; }
set_perm_recursive(){ :; }
"""

STATE_DOWN = """{
  "schema": 1,
  "revision": 3,
  "desired": {"running": true, "scope": "all", "autostart": true, "auto_update": false, "panel": true, "ui_scale": 100},
  "core": {"pid": 0, "start_ticks": 0, "started_at": 0, "version": "", "generation": 0},
  "config": {"source_saved": true, "generation": 0, "updated_at": 0, "last_error": null},
  "network": {"state": "down", "v4": true, "v6": true, "detail": null},
  "retry": {"core": {"attempts": 0, "next_at": 0, "reason": null}, "network": {"attempts": 0, "next_at": 0, "reason": null}},
  "monitors": {"netlink": "up", "inotify": "up", "supervisor": true}
}
"""


class Sandbox:
    """一次性的模块副本 + 数据目录，所有路径都在临时目录内。"""

    def __init__(self, root: Path, tmp: Path):
        self.root = root
        self.tmp = tmp
        self.mod = tmp / 'module'
        self.data = tmp / 'data'
        self.log = tmp / 'manager.log'
        self.rewrite()

    # ---- 准备 ----
    def rewrite(self):
        src = self.root / 'src' / 'module'
        if self.mod.exists():
            shutil.rmtree(self.mod)
        shutil.copytree(src, self.mod, symlinks=False)
        self.mod.chmod(0o755)
        for name in ('customize.sh', 'uninstall.sh', 'boot-completed.sh', 'service.sh', 'sb'):
            p = self.mod / name
            text = p.read_text()
            if DATA_PATH not in text and MOD_PATH not in text:
                raise AssertionError(f'{name} 未包含约定的固定路径')
            text = text.replace(DATA_PATH, str(self.data)).replace(MOD_PATH, str(self.mod))
            if '/data/adb' in text:
                raise AssertionError(f'{name} 仍残留 /data/adb 字样')
            if name == 'uninstall.sh':
                if 'LOCK_WAIT=10' not in text:
                    raise AssertionError('uninstall.sh 缺少 LOCK_WAIT=10 约定')
                text = text.replace('LOCK_WAIT=10', 'LOCK_WAIT=1')
            p.write_text(text)
        self.refresh_manifest()

    def refresh_manifest(self):
        """副本改过路径后重新计算摘要，等价于打包时重新生成 manifest.sha256。"""
        manifest = self.mod / 'manifest.sha256'
        lines = []
        for line in manifest.read_text().splitlines():
            if not line.strip():
                continue
            _, _, rel = line.partition('  ')
            lines.append(f'{hashlib.sha256((self.mod / rel).read_bytes()).hexdigest()}  {rel}')
        manifest.write_text('\n'.join(lines) + '\n')

    def install_manager_stub(self, body=''):
        p = self.mod / 'bin' / 'manager'
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(
            '#!/bin/sh\n'
            f'printf "%s\\n" "$*" >> {self.log}\n'
            'exit 0\n' + body
        )
        p.chmod(0o755)
        return p

    # ---- 执行 ----
    def run_customize(self, env=None):
        src = (self.mod / 'customize.sh').read_text()
        script = KSU_PRELUDE + f'MODPATH={self.mod}\n' + src
        return subprocess.run(['/bin/sh', '-c', script], cwd=self.tmp,
                              capture_output=True, text=True, env=env)

    def run_customize_as(self, framework, env=None):
        """按指定 Root 框架运行 customize.sh：只替换门禁用的环境变量。"""
        prelude = KSU_PRELUDE
        if framework == 'kernelsu':
            pass
        elif framework == 'apatch':
            prelude = prelude.replace('KSU=true\n', 'APATCH=true\n', 1)
        elif framework == 'magisk':
            prelude = prelude.replace('KSU=true\n', 'MAGISK_VER_CODE=27000\nMAGISK_VER=v27.0\n', 1)
        elif framework == 'none':
            prelude = prelude.replace('KSU=true\n', '', 1)
        else:
            raise ValueError(framework)
        env2 = dict(os.environ if env is None else env)
        for k in ('KSU', 'APATCH', 'MAGISK_VER_CODE', 'MAGISK_VER'):
            env2.pop(k, None)
        src = (self.mod / 'customize.sh').read_text()
        script = prelude + f'MODPATH={self.mod}\n' + src
        return subprocess.run(['/bin/sh', '-c', script], cwd=self.tmp,
                              capture_output=True, text=True, env=env2)

    def run_script(self, name, args=(), env=None):
        return subprocess.run(['/bin/sh', str(self.mod / name), *args], cwd=self.tmp,
                              capture_output=True, text=True, env=env)

    def calls(self):
        if not self.log.exists():
            return ''
        return self.log.read_text()

    def clear_calls(self):
        if self.log.exists():
            self.log.unlink()

    # ---- 夹具 ----
    def seed_user_data(self):
        """模拟用户已在数据目录里放好的核心/配置/面板；返回内容与权限快照。"""
        files = {
            'bin/sing-box': ('#!/bin/sh\n# user core\n', 0o755),
            'bin/sing-box.bak': ('# previous core\n', 0o700),
            'config/config.json': ('{"outbounds":[]}\n', 0o600),
            'config/remote.url': ('https://example.invalid/sub.json\n', 0o600),
            'config/panel.key': ('secret-panel-key\n', 0o600),
            'ui/index.html': ('<html><body>user panel</body></html>\n', 0o644),
            'logs/core.log': ('core log line\n', 0o600),
            'cache/ruleset.db': ('cache\n', 0o600),
        }
        for rel, (content, mode) in files.items():
            p = self.data / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
            p.chmod(mode)
        return snapshot(self.data)


# ---------------------------------------------------------------- static ----
def static_checks(root: Path):
    module = root / 'src' / 'module'
    texts = {p.relative_to(module).as_posix(): p.read_text(errors='replace')
             for p in sorted(module.rglob('*'))
             if p.is_file() and p.suffix in ('.sh', '.prop', '.md', '.txt', '.html', '')}
    joined = '\n'.join(texts.values())

    check('模块文件齐全', all((module / f).exists() for f in (
        'module.prop', 'customize.sh', 'boot-completed.sh', 'service.sh', 'uninstall.sh', 'sb',
        'META-INF/com/google/android/update-binary', 'META-INF/com/google/android/updater-script',
        'bin/manager', 'webroot/index.html', 'skip_mount', 'manifest.sha256',
        'licenses/sing-box.txt', 'licenses/MetaCubeXD.txt', 'licenses/Go.txt', 'licenses/GPL-3.0.txt')))

    props = dict(line.split('=', 1) for line in (module / 'module.prop').read_text().splitlines() if '=' in line)
    check('module.prop 字段', props == {
        'id': 'NakedSB', 'name': 'NakedSB', 'version': VERSION, 'versionCode': VERSION_CODE,
        'author': '4A', 'description': '基于 sing-box 的 Android 透明代理管理模块。'}, str(props))

    for bad in LEGACY_IDS:
        check(f'模块文本无旧命名 {bad}',
              all(bad.lower() not in t.lower() for t in texts.values()),
              str([k for k, v in texts.items() if bad.lower() in v.lower()]))

    kill_patterns = ('pkill', 'killall', 'pidof', 'ps -ef', 'ps -A', 'ps |')
    check('不按 cmdline 模糊杀进程',
          all(pat not in joined for pat in kill_patterns),
          str([pat for pat in kill_patterns if pat in joined]))
    check('不出现 /proc 扫描', '/proc' not in joined)

    cust = texts['customize.sh']
    check('customize 不下载核心', 'curl' not in cust and 'wget' not in cust)
    check('customize 不覆盖用户核心', 'bin/sing-box' not in cust and ' cp ' not in cust)
    check('customize 不递归改权限', 'set_perm_recursive' not in cust and 'chmod -R' not in cust)
    check('customize 写入 .nakedsb-owner', OWNER in cust)
    check('customize 接受 KernelSU / APatch / Magisk 三种框架',
          '${KSU:-}' in cust and '${APATCH:-}' in cust and 'MAGISK_VER_CODE' in cust and 'MAGISK_VER' in cust)
    check('customize 无框架时中止并提示支持范围',
          '仅支持 KernelSU / SukiSU / APatch / Magisk 环境安装' in cust)
    check('customize 对 Magisk 额外提示 WebUI 容器与命令行入口',
          'KSUWebUIStandalone / WebUI-X / MMRL' in cust and 'action.sh / sb' in cust)
    ub = texts['META-INF/com/google/android/update-binary']
    us = texts['META-INF/com/google/android/updater-script']
    check('updater-script 为固定单行 #MAGISK', us.strip() == '#MAGISK', repr(us))
    check('update-binary 为 Magisk 标准引导', ub.startswith('#!/sbin/sh') and 'util_functions.sh' in ub
          and 'install_module' in ub and 'MAGISK_VER_CODE' in ub)
    svc = texts['service.sh']
    check('service.sh 使用模块内 manager 路径', 'MGR="$MODDIR/bin/manager"' in svc)
    check('service.sh 由管理器权威判定开机意图', '"$MGR" daemon --boot' in svc and '"autostart":true' not in svc and '"running":true' not in svc)
    check('service.sh 在 KSU/APATCH 环境下直接退出', '${KSU:-}' in svc and '${APATCH:-}' in svc)
    check('service.sh 后台等待 boot_completed 不阻塞开机',
          'sys.boot_completed' in svc and 'sleep 2' in svc and ') </dev/null >/dev/null 2>&1 &' in svc)
    check('customize 不出现旧标识', LEGACY_IDS[0] not in cust)
    check('customize 不硬编码版本号（从 module.prop 读取）',
          'module.prop' in cust and not re.search(r'v?0\.[0-9]+\.[0-9]+', cust),
          str(re.findall(r'v?0\.[0-9]+\.[0-9]+', cust)))

    boot = texts['boot-completed.sh']
    check('boot 使用模块内 manager 路径', 'MGR="$MODDIR/bin/manager"' in boot)
    check('boot 由管理器权威校验开机意图', '"$MGR" daemon --boot' in boot and '"autostart":true' not in boot and '"running":true' not in boot)
    check('boot 不含轮询等待与 JSON 解析', 'sleep' not in boot and 'getprop' not in boot and '"running":true' not in boot)

    un = texts['uninstall.sh']
    check('uninstall 支持 --purge-data', '--purge-data' in un)
    check('uninstall 60s 超时', 'STOP_TIMEOUT=60' in un)
    check('uninstall 先 sb stop', 'run_limited "$MGR" stop' in un)
    check('uninstall 删除不使用通配', '*.pid' not in un and '*.lock' not in un,
          str([l for l in un.splitlines() if '*.pid' in l or '*.lock' in l]))
    run_owned = ('state.json', 'effective.json', 'sb.sock', 'netrules-lease.json', 'manager.lock')
    check('uninstall 运行文件白名单齐全',
          'RUN_OWNED="' in un and all(n in un for n in run_owned),
          str([n for n in run_owned if n not in un]))
    check('uninstall 拒绝 run 符号链接', '[ -L "$RUN" ]' in un)
    check('uninstall 等待 manager 锁', 'manager.lock' in un and 'LOCK_WAIT' in un and 'flock -n' in un)
    check('uninstall 锁仍被持有时让 daemon 退出', 'stop-daemon' in un and 'lock_held' in un)
    check('uninstall 删除前复查归属', un.count('owned') >= 3, str(un.count('owned')))


def manifest_check(root: Path):
    module = root / 'src' / 'module'
    manifest_path = module / 'manifest.sha256'
    ok, bad = True, []
    if not manifest_path.is_file():
        check('src/module/manifest.sha256 存在', False)
        return
    lines = [l for l in manifest_path.read_text().splitlines() if l.strip()]
    covered = set()
    for line in lines:
        digest, _, rel = line.partition('  ')
        covered.add(rel)
        p = module / rel
        if not p.is_file():
            ok = False
            bad.append(f'{rel}: missing')
            continue
        if hashlib.sha256(p.read_bytes()).hexdigest() != digest:
            ok = False
            bad.append(f'{rel}: digest')
    check('manifest 与源码树一致', ok, '; '.join(bad))
    man_u = manifest_path.read_text()
    check('manifest 不含 META-INF 条目（Magisk 解压会排除 META-INF）',
          'META-INF' not in man_u, [l for l in man_u.splitlines() if 'META-INF' in l][:3])
    need = {'bin/manager', 'webroot/index.html', 'customize.sh', 'uninstall.sh', 'boot-completed.sh', 'service.sh', 'sb'}
    check('manifest 覆盖 manager/webroot/脚本', need <= covered, str(need - covered))


# -------------------------------------------------------------- sandbox ----
def customize_checks(root: Path, tmp: Path):
    sb = Sandbox(root, tmp / 'main')
    check('沙箱路径在临时目录内', str(sb.data).startswith(str(tmp)) and str(sb.mod).startswith(str(tmp)))

    r = sb.run_customize()
    out = r.stdout + r.stderr
    check('customize 首装 rc=0', r.returncode == 0, out)
    check('customize 摘要校验通过', '摘要校验通过' in r.stdout, out)
    check('customize ui_print 显示 module.prop 版本', f'- NakedSB {VERSION}' in r.stdout, r.stdout)
    owner = sb.data / OWNER
    check('创建 .nakedsb-owner=NakedSB', owner.is_file() and owner.read_text().strip() == 'NakedSB')
    for sub in ('bin', 'config', 'cache', 'logs', 'run', 'ui'):
        p = sb.data / sub
        check(f'子目录 {sub} 存在且 0700', p.is_dir() and mode_of(p) == 0o700,
              f'{p.exists()} {oct(mode_of(p)) if p.exists() else "-"}')
    check('数据目录 0700', mode_of(sb.data) == 0o700, oct(mode_of(sb.data)))
    check('标识文件 0600', mode_of(owner) == 0o600, oct(mode_of(owner)))
    check('未下载/复制核心', not (sb.data / 'bin' / 'sing-box').exists())
    check('未写配置', not list((sb.data / 'config').iterdir()))
    check('未写面板', not list((sb.data / 'ui').iterdir()))
    check('占位 manager 保持不可执行', not (mode_of(sb.mod / 'bin' / 'manager') & 0o111),
          oct(mode_of(sb.mod / 'bin' / 'manager')))
    check('模块脚本设为 0700', mode_of(sb.mod / 'sb') == 0o700 and mode_of(sb.mod / 'customize.sh') == 0o700,
          oct(mode_of(sb.mod / 'sb')))

    # 幂等 + 保留用户文件
    seeded = sb.seed_user_data()
    r2 = sb.run_customize()
    check('customize 重复执行 rc=0', r2.returncode == 0, r2.stdout + r2.stderr)
    after = snapshot(sb.data)
    check('重复执行保留用户核心/配置/面板（内容与权限）', after == seeded,
          str(sorted(set(after.items()) ^ set(seeded.items()))[:6]))
    for sub in ('bin', 'config', 'cache', 'logs', 'run', 'ui'):
        check(f'重复执行后 {sub} 仍为 0700', mode_of(sb.data / sub) == 0o700, oct(mode_of(sb.data / sub)))
    check('重复执行未新增文件', set(after) == set(seeded), str(set(after) ^ set(seeded)))

    r3 = sb.run_customize()
    check('customize 第三次执行 rc=0 且状态不变', r3.returncode == 0 and snapshot(sb.data) == seeded,
          r3.stdout + r3.stderr)

    # 未撤销租约时拒绝继续
    lease = sb.data / 'run' / 'net.lease'
    lease.write_text('NSB_OUT pref=100 owned=1\n')
    r4 = sb.run_customize()
    check('存在接管租约时 customize 中止', r4.returncode != 0 and 'abort' in (r4.stdout + r4.stderr),
          r4.stdout + r4.stderr)
    lease.unlink()
    r5 = sb.run_customize()
    check('租约撤销后 customize 恢复 rc=0', r5.returncode == 0, r5.stdout + r5.stderr)


def root_framework_checks(root: Path, tmp: Path):
    """customize.sh 安装门禁：KernelSU / APatch / Magisk 均可安装，其余环境中止。"""
    for fw in ('kernelsu', 'apatch', 'magisk'):
        sb = Sandbox(root, tmp / f'fw-{fw}')
        r = sb.run_customize_as(fw)
        out = r.stdout + r.stderr
        check(f'{fw}：customize 安装成功 rc=0', r.returncode == 0, out)
        check(f'{fw}：创建数据目录与标识', (sb.data / OWNER).is_file() and (sb.data / 'run').is_dir())
        check(f'{fw}：未下载/复制核心', not (sb.data / 'bin' / 'sing-box').exists())
        check(f'{fw}：service.sh 设为 0700', mode_of(sb.mod / 'service.sh') == 0o700,
              oct(mode_of(sb.mod / 'service.sh')))
        if fw == 'magisk':
            check('magisk：安装输出提示 WebUI 容器与命令行入口',
                  'KSUWebUIStandalone' in out and 'MMRL' in out and 'action.sh / sb' in out, out)
        else:
            check(f'{fw}：安装输出不出现 Magisk 专属提示', 'KSUWebUIStandalone' not in out, out)

    sb0 = Sandbox(root, tmp / 'fw-none')
    r0 = sb0.run_customize_as('none')
    out0 = r0.stdout + r0.stderr
    check('无 Root 框架：customize 中止', r0.returncode != 0 and 'abort' in out0, out0)
    check('无 Root 框架：未创建数据目录', not sb0.data.exists(), str(sb0.data))
    check('无 Root 框架：提示支持范围',
          'KernelSU' in out0 and 'APatch' in out0 and 'Magisk' in out0, out0)


def magisk_service_checks(root: Path, tmp: Path):
    """service.sh：Magisk 开机拉起一次 daemon --boot；KSU/APatch 直接退出；禁用/无状态不拉起。"""
    sb = Sandbox(root, tmp / 'magisk-service')
    sb.install_manager_stub()
    (sb.data / 'run').mkdir(parents=True)
    state = sb.data / 'run' / 'state.json'
    state.write_text('{"schema":1,"desired":{"running":true,"autostart":true}}')

    fakebin = tmp / 'fakesvcbin'
    fakebin.mkdir(parents=True, exist_ok=True)
    gp = fakebin / 'getprop'
    gp.write_text('#!/bin/sh\nif [ "$1" = sys.boot_completed ]; then echo 1; fi\nexit 0\n')
    gp.chmod(0o755)
    env = dict(os.environ)
    for k in ('KSU', 'APATCH'):
        env.pop(k, None)
    env['PATH'] = str(fakebin) + os.pathsep + env.get('PATH', '')

    def run_service(env2):
        sb.clear_calls()
        r = subprocess.run(['/bin/sh', str(sb.mod / 'service.sh')], cwd=sb.tmp,
                           env=env2, capture_output=True, text=True)
        time.sleep(0.6)
        return r, sb.calls()

    r, calls = run_service(env)
    check('service.sh（Magisk）：立即退出码 0 不阻塞开机', r.returncode == 0, r.stdout + r.stderr)
    check('service.sh（Magisk）：拉起 manager daemon --boot', 'daemon --boot' in calls, calls)

    env_ksu = dict(env)
    env_ksu['KSU'] = 'true'
    r, calls = run_service(env_ksu)
    check('service.sh：KSU 环境下不重复拉起', r.returncode == 0 and calls == '', calls)
    env_ap = dict(env)
    env_ap['APATCH'] = 'true'
    r, calls = run_service(env_ap)
    check('service.sh：APatch 环境下不重复拉起', r.returncode == 0 and calls == '', calls)

    (sb.mod / 'disable').write_text('')
    r, calls = run_service(env)
    check('service.sh：模块被禁用时不拉起', calls == '', calls)
    (sb.mod / 'disable').unlink()
    (sb.mod / 'remove').write_text('')
    r, calls = run_service(env)
    check('service.sh：模块被标记删除时不拉起', calls == '', calls)
    (sb.mod / 'remove').unlink()
    state.unlink()
    r, calls = run_service(env)
    check('service.sh：无 state.json 时不拉起', calls == '', calls)


def foreign_dir_checks(root: Path, tmp: Path):
    # 1) 外部数据目录（无标识）
    sb = Sandbox(root, tmp / 'foreign')
    sb.data.mkdir(parents=True)
    (sb.data / 'foreign.txt').write_text('keep me\n')
    (sb.data / 'bin').mkdir()
    (sb.data / 'bin' / 'sing-box').write_text('other project core\n')
    before = snapshot(sb.data)
    r = sb.run_customize()
    check('外部数据目录：中止安装', r.returncode != 0, r.stdout + r.stderr)
    check('外部数据目录：内容完全保留', snapshot(sb.data) == before, str(snapshot(sb.data)))
    check('外部数据目录：未写入标识', not (sb.data / OWNER).exists())

    # 2) 旧版标识目录：不迁移，直接拒绝
    sb2 = Sandbox(root, tmp / 'legacy')
    sb2.data.mkdir(parents=True)
    (sb2.data / LEGACY_OWNER).write_text(LEGACY_OWNER[1:-6] + '\n')
    before2 = snapshot(sb2.data)
    r2 = sb2.run_customize()
    check('旧标识目录：中止安装且不改动', r2.returncode != 0 and snapshot(sb2.data) == before2,
          r2.stdout + r2.stderr)

    # 3) 数据路径是符号链接
    sb3 = Sandbox(root, tmp / 'symlink')
    real = tmp / 'realdata'
    real.mkdir(parents=True)
    (real / 'keep.txt').write_text('keep\n')
    os.symlink(real, sb3.data)
    r3 = sb3.run_customize()
    check('符号链接数据目录：中止安装', r3.returncode != 0, r3.stdout + r3.stderr)
    check('符号链接目标未被写入', sorted(p.name for p in real.iterdir()) == ['keep.txt'],
          str(sorted(p.name for p in real.iterdir())))

    # 4) run 子目录是符号链接（六个子目录之一）
    sb5 = Sandbox(root, tmp / 'runsymlink')
    r5a = sb5.run_customize()
    check('run 符号链接用例：首次安装成功', r5a.returncode == 0, r5a.stdout + r5a.stderr)
    ext = tmp / 'ext-run'
    ext.mkdir(parents=True)
    (ext / 'keep.txt').write_text('outside\n')
    shutil.rmtree(sb5.data / 'run')
    os.symlink(ext, sb5.data / 'run')
    r5b = sb5.run_customize()
    check('run 为符号链接：customize 拒绝', r5b.returncode != 0 and 'abort' in (r5b.stdout + r5b.stderr),
          r5b.stdout + r5b.stderr)
    check('run 为符号链接：未写入链接目标', sorted(p.name for p in ext.iterdir()) == ['keep.txt'],
          str(sorted(p.name for p in ext.iterdir())))

    # 5) 数据路径是普通文件
    sb4 = Sandbox(root, tmp / 'notdir')
    sb4.mod.mkdir(parents=True, exist_ok=True)
    sb4.data.parent.mkdir(parents=True, exist_ok=True)
    sb4.data.write_text('i am a file\n')
    r4 = sb4.run_customize()
    check('数据路径不是目录：中止安装且不改动',
          r4.returncode != 0 and sb4.data.read_text() == 'i am a file\n', r4.stdout + r4.stderr)


def prepare_full(sb: Sandbox):
    """装好数据目录 + 用户文件 + 运行状态，并装 manager 桩。"""
    r = sb.run_customize()
    assert r.returncode == 0, r.stdout + r.stderr
    snapshot_dirs = sb.seed_user_data()
    run = sb.data / 'run'
    (run / 'state.json').write_text(STATE_DOWN)
    (run / 'effective.json').write_text('{}\n')
    (run / 'sb.sock').write_text('')
    (run / 'manager.lock').write_text('')          # 已释放的 flock 文件（daemon 退出后仍留在磁盘）
    user_files = {k: v for k, v in snapshot_dirs.items() if not k.startswith('run')}
    return user_files


def uninstall_checks(root: Path, tmp: Path):
    # 1) 默认卸载：停止服务、清理运行状态、保留用户数据
    sb = Sandbox(root, tmp / 'un-default')
    user_files = prepare_full(sb)
    sb.install_manager_stub()
    r = sb.run_script('uninstall.sh')
    out = r.stdout + r.stderr
    check('默认卸载 rc=0', r.returncode == 0, out)
    check('卸载调用了 sb stop', 'stop' in sb.calls(), sb.calls())
    check('卸载未调用 scope off（无租约）', 'scope off' not in sb.calls(), sb.calls())
    run = sb.data / 'run'
    leftovers = [p.name for p in run.iterdir()] if run.is_dir() else []
    check('manager 运行状态已清理', not leftovers, str(leftovers))
    after = snapshot(sb.data)
    kept = {k: v for k, v in after.items() if k in user_files}
    check('默认卸载保留用户核心/配置/远程链接/面板', kept == user_files,
          str(sorted(set(kept.items()) ^ set(user_files.items()))[:6]))
    check('默认卸载保留数据目录与标识',
          sb.data.is_dir() and (sb.data / OWNER).read_text().strip() == 'NakedSB')
    check('默认卸载在输出中说明保留', 'kept' in r.stdout, r.stdout)

    # 2) --purge-data 才删除
    sb2 = Sandbox(root, tmp / 'un-purge')
    prepare_full(sb2)
    sb2.install_manager_stub()
    r2 = sb2.run_script('uninstall.sh', ['--purge-data'])
    check('--purge-data rc=0', r2.returncode == 0, r2.stdout + r2.stderr)
    check('--purge-data 删除数据目录', not sb2.data.exists(), r2.stdout)
    check('--purge-data 不动模块目录', (sb2.mod / 'module.prop').is_file())

    # 3) 租约未撤销：保留一切并失败
    sb3 = Sandbox(root, tmp / 'un-lease')
    prepare_full(sb3)
    (sb3.data / 'run' / 'net.lease').write_text('NSB_OUT owned=1\n')
    sb3.install_manager_stub()
    r3 = sb3.run_script('uninstall.sh', ['--purge-data'])
    check('租约未撤销时卸载失败 (rc!=0)', r3.returncode != 0, r3.stdout + r3.stderr)
    check('租约未撤销时保留 state.json', (sb3.data / 'run' / 'state.json').is_file())
    check('租约未撤销时不删除数据目录', sb3.data.is_dir())
    check('租约未撤销时尝试二次撤销', 'scope off' in sb3.calls(), sb3.calls())

    # 4) 无标识数据目录：不删任何东西
    sb4 = Sandbox(root, tmp / 'un-foreign')
    sb4.data.mkdir(parents=True)
    (sb4.data / 'foreign.txt').write_text('keep\n')
    sb4.install_manager_stub()
    r4 = sb4.run_script('uninstall.sh', ['--purge-data'])
    check('无标识目录：卸载不改动数据', r4.returncode == 0 and (sb4.data / 'foreign.txt').read_text() == 'keep\n',
          r4.stdout + r4.stderr)
    check('无标识目录：仍尝试停止服务', 'stop' in sb4.calls(), sb4.calls())

    # 5) run 是符号链接：拒绝清理，保持目标原样
    sb6 = Sandbox(root, tmp / 'un-runsymlink')
    prepare_full(sb6)
    sb6.install_manager_stub()
    ext6 = tmp / 'ext-un-run'
    ext6.mkdir(parents=True)
    (ext6 / 'state.json').write_text('outside state\n')
    (ext6 / 'important.txt').write_text('do not delete\n')
    shutil.rmtree(sb6.data / 'run')
    os.symlink(ext6, sb6.data / 'run')
    r6 = sb6.run_script('uninstall.sh', ['--purge-data'])
    check('run 为符号链接：卸载拒绝清理 (rc!=0)', r6.returncode != 0, r6.stdout + r6.stderr)
    check('run 为符号链接：目标文件未被删除',
          sorted(p.name for p in ext6.iterdir()) == ['important.txt', 'state.json'],
          str(sorted(p.name for p in ext6.iterdir())))
    check('run 为符号链接：数据目录保留', sb6.data.is_dir() and (sb6.data / OWNER).is_file())

    # 6) run 内的用户陌生文件不在白名单，卸载不得触碰
    sb7 = Sandbox(root, tmp / 'un-runuser')
    prepare_full(sb7)
    sb7.install_manager_stub()
    run7 = sb7.data / 'run'
    (run7 / 'user.pid').write_text('99999\n')
    (run7 / 'notes.txt').write_text('user notes\n')
    (run7 / 'net.lease').write_text('')      # 空的历史命名租约文件
    before7 = snapshot(run7)
    r7 = sb7.run_script('uninstall.sh')
    check('白名单卸载 rc=0', r7.returncode == 0, r7.stdout + r7.stderr)
    left7 = sorted(p.name for p in run7.iterdir())
    check('run 内用户陌生文件不被删除', left7 == ['net.lease', 'notes.txt', 'user.pid'], str(left7))
    for name in ('state.json', 'effective.json', 'sb.sock', 'manager.lock'):
        check(f'白名单文件已删除：{name}', not (run7 / name).exists())
    after7 = snapshot(run7)
    check('用户陌生文件内容与权限未变',
          {k: v for k, v in after7.items() if k in ('user.pid', 'notes.txt', 'net.lease')}
          == {k: v for k, v in before7.items() if k in ('user.pid', 'notes.txt', 'net.lease')},
          str(after7))
    check('非空 run 目录不被 rmdir', run7.is_dir())

    # 7) daemon 仍持有 manager.lock：保留数据与 socket，退出非 0
    sb8 = Sandbox(root, tmp / 'un-locked')
    prepare_full(sb8)
    sb8.install_manager_stub()
    import fcntl
    lock_file = open(sb8.data / 'run' / 'manager.lock', 'a+')
    fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        r8 = sb8.run_script('uninstall.sh', ['--purge-data'])
    finally:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        lock_file.close()
    out8 = r8.stdout + r8.stderr
    check('锁被持有：卸载失败 (rc!=0)', r8.returncode != 0, out8)
    check('锁被持有：保留 state.json / sb.sock / manager.lock',
          all((sb8.data / 'run' / n).exists() for n in ('state.json', 'sb.sock', 'manager.lock')),
          str(sorted(p.name for p in (sb8.data / 'run').iterdir())))
    check('锁被持有：不删除数据目录', sb8.data.is_dir())
    check('锁被持有：输出提示锁未释放', 'lock' in r8.stdout.lower(), r8.stdout)
    # 锁释放后再卸载应成功
    r8b = sb8.run_script('uninstall.sh')
    check('锁释放后卸载成功且清理运行状态',
          r8b.returncode == 0 and not (sb8.data / 'run').exists(), r8b.stdout + r8b.stderr)

    # 8) 没有 timeout 命令时走内置超时分支
    busybox = shutil.which('busybox')
    if busybox:
        fakebin = tmp / 'fakebin'
        fakebin.mkdir(parents=True, exist_ok=True)
        for applet in ('sh', 'cat', 'tr', 'rm', 'rmdir', 'sleep', 'kill', 'mkdir', 'chmod',
                       'head', 'od', 'flock', 'true'):
            link = fakebin / applet
            if not link.exists():
                link.symlink_to(busybox)
        sb5 = Sandbox(root, tmp / 'un-notimeout')
        prepare_full(sb5)
        sb5.install_manager_stub()
        env = dict(os.environ)
        env['PATH'] = str(fakebin)
        r5 = subprocess.run(['/bin/sh', str(sb5.mod / 'uninstall.sh')], cwd=tmp, env=env,
                            capture_output=True, text=True)
        check('PATH 无 timeout 时卸载仍成功', r5.returncode == 0, r5.stdout + r5.stderr)
        check('PATH 无 timeout 时仍清理运行状态',
              not (sb5.data / 'run' / 'state.json').exists(), r5.stdout)
    else:
        print('SKIP  PATH 无 timeout 分支（未找到 busybox）')


def boot_checks(root: Path, tmp: Path):
    sb = Sandbox(root, tmp / 'boot')
    sb.install_manager_stub()
    sb.data.mkdir(parents=True)
    (sb.data / 'run').mkdir()

    def run_boot():
        sb.clear_calls()
        r = sb.run_script('boot-completed.sh')
        time.sleep(0.4)
        return r, sb.calls()

    def write_state(running, autostart):
        (sb.data / 'run' / 'state.json').write_text(
            '{"schema":1,"desired":{"running":%s,"scope":"off","autostart":%s}}'
            % ('true' if running else 'false', 'true' if autostart else 'false'))

    r, calls = run_boot()
    check('boot：无 state.json 时不拉起 daemon', r.returncode == 0 and calls == '', calls)

    # 开机意图（autostart/running/校验和）由管理器 bootIntent 权威判定，
    # 脚本只在 state.json 存在时拉起一次 daemon --boot，不再用 shell 解析 JSON。
    write_state(True, True)
    r, calls = run_boot()
    check('boot：有 state.json 时拉起 manager daemon --boot', 'daemon --boot' in calls, calls)

    write_state(False, False)
    r, calls = run_boot()
    check('boot：无论意图如何都交由管理器判定', 'daemon --boot' in calls, calls)

    (sb.mod / 'disable').write_text('')
    write_state(True, True)
    r, calls = run_boot()
    check('boot：模块被禁用时不拉起', calls == '', calls)
    (sb.mod / 'disable').unlink()

    (sb.mod / 'remove').write_text('')
    write_state(True, True)
    r, calls = run_boot()
    check('boot：模块被标记删除时不拉起', calls == '', calls)
    (sb.mod / 'remove').unlink()

    # sb 入口别名
    sb.clear_calls()
    r = sb.run_script('sb', ['status', '--json'])
    check('sb 透传参数到 manager', r.returncode == 0 and sb.calls().strip() == 'status --json', sb.calls())


def zip_version(path: Path):
    """从 NakedSB-vX.Y.Z(.zip|-source.zip) 取版本号元组。"""
    m = re.search(r'-v(\d+)\.(\d+)\.(\d+)', path.name)
    return tuple(int(g) for g in m.groups()) if m else (0, 0, 0)


def zip_perms(zf) -> dict:
    """{zip 内相对路径: 权限位}，取自 external_attr 高 16 位的 Unix mode。"""
    return {i.filename: (i.external_attr >> 16) & 0o777 for i in zf.infolist() if not i.is_dir()}


def install_zip_checks(root: Path, tmp: Path, zip_path: Path):
    """安装包：manifest、体积约束、customize.sh 可执行成功与幂等（只在临时目录内）。"""
    import zipfile

    base = tmp / 'zip'
    mod = base / 'module'
    data = base / 'data'
    mod.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path) as zf:
        if zf.testzip() is not None:
            check('安装包 zip 完整', False, 'testzip failed')
            return
        zf.extractall(mod)
        manifest = zf.read('manifest.sha256').decode()
        covered = {l.partition('  ')[2] for l in manifest.splitlines() if l.strip()}
        check('安装包 manifest 覆盖 manager/webroot/脚本',
              {'bin/manager', 'webroot/index.html', 'customize.sh', 'uninstall.sh', 'boot-completed.sh', 'sb'} <= covered,
              str(covered))
        bad = [rel for rel in covered
               if hashlib.sha256(zf.read(rel)).hexdigest() !=
               next(l.partition('  ')[0] for l in manifest.splitlines() if l.endswith('  ' + rel))]
        check('安装包 manifest 摘要与实际内容一致', not bad, str(bad))
        names = zf.namelist()
        check('安装包不含核心/面板大文件',
              not any(n in ('bin/sing-box',) or n.startswith(('payload/', 'ui/')) for n in names),
              str(names))
        perms = zip_perms(zf)
        check('安装包内 action.sh 可执行 0755', perms.get('action.sh') == 0o755, str(perms.get('action.sh')))
        check('安装包内 service.sh 可执行 0755', perms.get('service.sh') == 0o755, str(perms.get('service.sh')))
        check('安装包含 Magisk 引导 update-binary / updater-script',
              'META-INF/com/google/android/update-binary' in names
              and 'META-INF/com/google/android/updater-script' in names, str(names))
        check('安装包内 update-binary 可执行 0755',
              perms.get('META-INF/com/google/android/update-binary') == 0o755,
              str(perms.get('META-INF/com/google/android/update-binary')))
        check('安装包内 updater-script 为 #MAGISK',
              zf.read('META-INF/com/google/android/updater-script').decode().strip() == '#MAGISK')
        check('安装包内 bin/manager 可执行 0755', perms.get('bin/manager') == 0o755, str(perms.get('bin/manager')))

    for name in ('customize.sh', 'uninstall.sh', 'boot-completed.sh', 'service.sh', 'sb'):
        f = mod / name
        f.write_text(f.read_text().replace(DATA_PATH, str(data)).replace(MOD_PATH, str(mod)))
    lines = []
    for line in (mod / 'manifest.sha256').read_text().splitlines():
        if not line.strip():
            continue
        _, _, rel = line.partition('  ')
        lines.append(hashlib.sha256((mod / rel).read_bytes()).hexdigest() + '  ' + rel)
    (mod / 'manifest.sha256').write_text('\n'.join(lines) + '\n')
    src = (mod / 'customize.sh').read_text()
    r = subprocess.run(['/bin/sh', '-c', KSU_PRELUDE + f'MODPATH={mod}\n' + src],
                       cwd=base, capture_output=True, text=True)
    check('安装包内 customize.sh 可执行成功', r.returncode == 0, r.stdout + r.stderr)
    check('安装包内 customize.sh 建立数据目录与标识',
          (data / OWNER).is_file() and (data / OWNER).read_text().strip() == 'NakedSB',
          r.stdout + r.stderr)
    check('安装包内 customize.sh 显示 module.prop 版本', f'- NakedSB {VERSION}' in r.stdout, r.stdout)
    r2 = subprocess.run(['/bin/sh', '-c', KSU_PRELUDE + f'MODPATH={mod}\n' + src],
                        cwd=base, capture_output=True, text=True)
    check('安装包内 customize.sh 二次执行幂等', r2.returncode == 0, r2.stdout + r2.stderr)


def source_zip_checks(root: Path, zip_path: Path):
    """源码包：逐字节与磁盘一致、无二进制/assets，且打包权限映射正确。"""
    import zipfile

    with zipfile.ZipFile(zip_path) as zf:
        if zf.testzip() is not None:
            check('源码包 zip 完整', False, 'testzip failed')
            return
        names = zf.namelist()
        diff = [n for n in names
                if not (root / n).is_file() or zf.read(n) != (root / n).read_bytes()]
        check('源码包内容与磁盘逐字节一致', not diff, str(diff[:6]))
        for rel in ('src/module/customize.sh', 'src/module/uninstall.sh', 'src/module/module.prop',
                    'src/module/manifest.sha256'):
            check(f'源码包内 {rel} 与权威文件一致',
                  rel in names and zf.read(rel) == (root / rel).read_bytes(), rel)
        check('源码包不含二进制', not any(looks_binary(zf.read(n)) for n in names))
        check('源码包不含 src/assets', not any(n.startswith('src/assets/') for n in names))
        perms = zip_perms(zf)
        check('源码包内 src/module/action.sh 权限 0700', perms.get('src/module/action.sh') == 0o700,
              str(perms.get('src/module/action.sh')))
        check('源码包内 src/module/sb 权限 0700', perms.get('src/module/sb') == 0o700,
              str(perms.get('src/module/sb')))
        check('源码包内 src/module/service.sh 权限 0700', perms.get('src/module/service.sh') == 0o700,
              str(perms.get('src/module/service.sh')))
        others = sorted(n for n, m in perms.items()
                        if n not in ('src/module/action.sh', 'src/module/sb', 'src/module/service.sh') and m != 0o644)
        check('源码包其余条目统一 0644', not others, str(others[:5]))


def zip_checks(root: Path, tmp: Path):
    """若已构建当前版本的安装包/源码包，则顺带验证包内 manifest、权限与 customize.sh。

    只校验版本号与 VERSION 一致的产物：dist/ 里旧版本包不做验证，避免用新源码的期望去套旧包。
    """
    dist = root / 'dist'
    want = zip_version(Path(f'NakedSB-{VERSION}.zip'))
    zips = [p for p in dist.glob('NakedSB-v*.zip') if '-source' not in p.name] if dist.is_dir() else []
    src_zips = list(dist.glob('NakedSB-v*-source.zip')) if dist.is_dir() else []
    install = [p for p in sorted(zips, key=zip_version) if zip_version(p) == want]
    source = [p for p in sorted(src_zips, key=zip_version) if zip_version(p) == want]
    if install:
        install_zip_checks(root, tmp, install[-1])
    else:
        print(f'SKIP  安装包检查（dist/ 尚无 NakedSB-{VERSION}.zip，先运行 python3 src/package.py）')
    if source:
        source_zip_checks(root, source[-1])
    else:
        print(f'SKIP  源码包一致性检查（dist/ 尚无 NakedSB-{VERSION}-source.zip）')


def run_group(label, fn, *args):
    """单组出错不影响其它组继续跑，但会计为失败。"""
    try:
        fn(*args)
    except Exception:  # noqa: BLE001 - 探针需要把异常变成失败项
        traceback.print_exc()
        check(f'{label}：未抛异常', False, 'exception')


def run_all(root: Path, tmp: Path):
    run_group('static', static_checks, root)
    run_group('manifest', manifest_check, root)
    run_group('customize', customize_checks, root, tmp)
    run_group('root-framework', root_framework_checks, root, tmp)
    run_group('magisk-service', magisk_service_checks, root, tmp)
    run_group('foreign-dir', foreign_dir_checks, root, tmp)
    run_group('uninstall', uninstall_checks, root, tmp)
    run_group('boot', boot_checks, root, tmp)
    run_group('zip', zip_checks, root, tmp)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    root = find_root()
    print(f'root: {root}')
    real_data_existed = Path(DATA_PATH).exists() or Path(MOD_PATH).exists()
    before = tree_hash(root / 'src' / 'module')
    tmp = Path(tempfile.mkdtemp(prefix='nakedsb-probe-'))
    print(f'sandbox: {tmp}')
    try:
        run_all(root, tmp)
    finally:
        if '--keep' not in argv:
            shutil.rmtree(tmp, ignore_errors=True)
        else:
            print(f'kept sandbox: {tmp}')
    after = tree_hash(root / 'src' / 'module')
    check('src/module 未被测试修改', before == after,
          str(sorted(set(before.items()) ^ set(after.items()))[:4]))
    if not real_data_existed:
        check('未创建 /data/adb 路径', not Path(DATA_PATH).exists() and not Path(MOD_PATH).exists())

    failed = [r for r in RESULTS if not r[0]]
    print(f'\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed')
    if failed:
        for _, name, detail in failed:
            print(f'FAILED: {name}  {detail}')
        return 1
    print('installer probe: OK')
    return 0


if __name__ == '__main__':
    sys.exit(main())
