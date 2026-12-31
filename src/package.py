#!/usr/bin/env python3
"""NakedSB 打包脚本。

产物（默认写入 ../dist）：
  NakedSB-v0.3.11.zip         安装包：模块脚本（含 action.sh）+ manager 二进制 + WebUI + 许可 + 摘要
  NakedSB-v0.3.11-source.zip  源码包：src/（含 package.py）、README、LICENSE、.gitignore，不含二进制

规则：
  - 安装包不含 sing-box 核心与面板静态资源（由用户自行放置到 /data/adb/sing-box/{bin,ui}）
  - manager 二进制从 src/assets/manager 注入到模块包内的 bin/manager
  - manifest.sha256 覆盖模块脚本、manager、webroot 与 bin/ 下的二进制，并在打包后逐条校验
  - 只读仓库内文件，不访问任何设备路径；唯一会改写源码树的操作是 --refresh-manifest

用法：
  python3 src/package.py                    # 打包（要求 src/assets/manager 存在）
  python3 src/package.py --skeleton         # 骨架包：bin/manager 用占位说明文本
  python3 src/package.py --refresh-manifest # 仅刷新 src/module/manifest.sha256
  python3 src/package.py --out DIR          # 指定输出目录
"""
from __future__ import annotations

import argparse
import subprocess
import hashlib
import shutil
import sys
import zipfile
from pathlib import Path

MODULE_ID = 'NakedSB'
VERSION = 'v0.3.11'
VERSION_CODE = '311'

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / 'src'
MODULE_DIR = SRC / 'module'
ASSETS_DIR = SRC / 'assets'
DIST_DIR = ROOT / 'dist'

MANAGER_NAME = 'manager'
MANAGER_SRC = ASSETS_DIR / MANAGER_NAME
MANAGER_DST = f'bin/{MANAGER_NAME}'

MANIFEST_NAME = 'manifest.sha256'
SKIP_MOUNT_NAME = 'skip_mount'

# manifest.sha256 覆盖范围：模块脚本 + manager + webroot + bin/ 下的二进制
MANIFEST_EXACT = ('manager', 'customize.sh', 'boot-completed.sh', 'uninstall.sh', 'sb', 'service.sh', 'action.sh')
MANIFEST_PREFIXES = ('bin/', 'webroot/', 'lib/')

# 安装包必须包含的条目
REQUIRED_ENTRIES = (
    'module.prop',
    'customize.sh',
    'boot-completed.sh',
    'service.sh',
    'uninstall.sh',
    'sb',
    'action.sh',
    MANAGER_DST,
    'webroot/index.html',
    'licenses/sing-box.txt',
    'licenses/MetaCubeXD.txt',
    'licenses/Go.txt',
    'licenses/GPL-3.0.txt',
    MANIFEST_NAME,
    SKIP_MOUNT_NAME,
    'META-INF/com/google/android/update-binary',
    'META-INF/com/google/android/updater-script',
)

# 安装包禁止出现的核心/面板大文件
FORBIDDEN_EXACT = ('bin/sing-box', 'bin/sing-box.bak', 'payload/sing-box')
FORBIDDEN_PREFIXES = ('payload/', 'ui/', 'webroot/ui/')
MAX_ENTRY_BYTES = 48 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024

# 安装包里不允许出现的旧命名（按片段拼接，避免源码树里再出现旧 ID 字面量）
LEGACY_IDS = ('fux' + 'isb', 'fux' + 'i', '小米')
FORBIDDEN_TEXT = LEGACY_IDS
TEXT_SUFFIXES = ('.sh', '.prop', '.md', '.txt', '.html', '.json')
TEXT_EXACT = ('sb', MANAGER_DST, SKIP_MOUNT_NAME, MANIFEST_NAME,
              'META-INF/com/google/android/update-binary', 'META-INF/com/google/android/updater-script')

EXPECTED_PROPS = {
    'id': MODULE_ID,
    'name': MODULE_ID,
    'version': VERSION,
    'versionCode': VERSION_CODE,
    'author': '4A',
    'description': '基于 sing-box 的 Android 透明代理管理模块。',
}

# 源码包
# package.py 位于 src/ 下，随 src 一起进入源码包
SOURCE_ROOTS = ('README.md', 'LICENSE', '.gitignore', 'src')
SOURCE_SKIP_DIR_NAMES = {'.git', '__pycache__', 'node_modules', 'dist', '.idea', '.gradle', 'build'}
SOURCE_SKIP_PREFIXES = ('src/assets/',)
SOURCE_BINARY_SUFFIXES = ('.so', '.a', '.o', '.dylib', '.class', '.jar', '.dex', '.apk', '.exe', '.out')
SOURCE_MAX_BYTES = 8 * 1024 * 1024
BINARY_MAGICS = (b'\x7fELF', b'MZ', b'\xcf\xfa\xed\xfe', b'\xfe\xed\xfa\xcf', b'\xca\xfe\xba\xbe')

ZIP_DATE = (1980, 1, 1, 0, 0, 0)
EXEC_ENTRIES = ('sb', 'action.sh', 'customize.sh', 'boot-completed.sh', 'uninstall.sh', 'service.sh', MANAGER_DST,
                'META-INF/com/google/android/update-binary')

# zip external_attr 高 16 位是 Unix mode（S_IFREG | 权限位），低 16 位是 DOS 属性
MODE_REG_FILE = 0o100000
MODE_FILE = 0o644
MODE_EXEC = 0o755
# 源码包内必须带可执行权限的条目：action.sh 由 Root 管理器直接执行，必须是 0700；
# sb 是管理器入口、service.sh 是 Magisk 开机入口，同样是 0700。源码包不能依赖解包端 umask，权限写进 zip 本身。
SOURCE_FILE_MODES = {
    'src/module/action.sh': 0o700,
    'src/module/sb': 0o700,
    'src/module/service.sh': 0o700,
}


class PackageError(Exception):
    """打包/校验失败。"""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_elf_aarch64(data: bytes) -> bool:
    # ELF magic + 64bit + little endian + EM_AARCH64(183)
    return (
        len(data) >= 20
        and data[:4] == b'\x7fELF'
        and data[4] == 2
        and data[5] == 1
        and int.from_bytes(data[18:20], 'little') == 183
    )


def looks_binary(data: bytes) -> bool:
    return any(data.startswith(m) for m in BINARY_MAGICS)


def is_text_entry(rel: str) -> bool:
    if rel in TEXT_EXACT:
        return rel != MANAGER_DST  # bin/manager 可能是 ELF，单独判断
    return rel.endswith(TEXT_SUFFIXES)


def module_entries(module_dir: Path) -> dict:
    """读取 src/module 下所有普通文件，返回 {zip 内相对路径: bytes}。"""
    if not module_dir.is_dir():
        raise PackageError(f'模块目录不存在：{module_dir}')
    entries = {}
    for path in sorted(module_dir.rglob('*')):
        rel = path.relative_to(module_dir).as_posix()
        if path.is_symlink():
            raise PackageError(f'模块目录不允许符号链接：{rel}')
        if path.is_dir():
            continue
        if rel == MANIFEST_NAME:
            continue  # 每次打包重新生成
        if '__pycache__' in path.parts or path.name in ('.DS_Store',):
            continue
        entries[rel] = path.read_bytes()
    if not entries:
        raise PackageError(f'模块目录为空：{module_dir}')
    return entries


def build_manifest(entries: dict) -> bytes:
    lines = []
    for rel in sorted(entries):
        if rel in (MANIFEST_NAME, SKIP_MOUNT_NAME):
            continue
        if not (rel in MANIFEST_EXACT or rel.startswith(MANIFEST_PREFIXES)):
            continue
        if rel.startswith('META-INF/'):
            # Magisk 解压模块时会排除 META-INF/，写进 manifest 会让 customize.sh 的校验在 Magisk 上失败。
            raise PackageError(f'META-INF 不得写入 manifest.sha256：{rel}')
        lines.append(f'{sha256_hex(entries[rel])}  {rel}')
    if not lines:
        raise PackageError('manifest.sha256 没有任何条目，检查 MANIFEST_* 配置')
    return ''.join(line + '\n' for line in lines).encode()


def verify_manifest_bytes(manifest: bytes, entries: dict) -> None:
    seen = set()
    for line in manifest.decode().splitlines():
        if not line.strip():
            continue
        digest, _, rel = line.partition('  ')
        if not rel:
            raise PackageError(f'manifest 行格式错误：{line!r}')
        if rel.startswith('META-INF/'):
            raise PackageError(f'manifest 不得包含 META-INF 条目：{rel}')
        if rel in seen:
            raise PackageError(f'manifest 条目重复：{rel}')
        seen.add(rel)
        if rel not in entries:
            raise PackageError(f'manifest 指向不存在的条目：{rel}')
        if sha256_hex(entries[rel]) != digest:
            raise PackageError(f'manifest 摘要不匹配：{rel}')
    for need in (MANAGER_DST, 'webroot/index.html', 'customize.sh'):
        if need not in seen:
            raise PackageError(f'manifest 未覆盖必需条目：{need}')


def check_module_prop(entries: dict) -> None:
    if 'module.prop' not in entries:
        raise PackageError('缺少 module.prop')
    props = {}
    for line in entries['module.prop'].decode().splitlines():
        if '=' in line:
            k, _, v = line.partition('=')
            props[k.strip()] = v.strip()
    for key, want in EXPECTED_PROPS.items():
        got = props.get(key)
        if got != want:
            raise PackageError(f'module.prop {key} 应为 {want!r}，实际 {got!r}')
    extra = sorted(set(props) - set(EXPECTED_PROPS))
    if extra:
        raise PackageError(f'module.prop 出现未约定字段：{extra}')


def check_install_entries(entries: dict) -> None:
    for rel, data in entries.items():
        if rel.startswith('/') or '..' in Path(rel).parts:
            raise PackageError(f'非法条目路径：{rel}')
        if rel in FORBIDDEN_EXACT or rel.startswith(FORBIDDEN_PREFIXES):
            raise PackageError(f'安装包不得包含核心/面板文件：{rel}')
        if len(data) > MAX_ENTRY_BYTES:
            raise PackageError(f'条目过大（{len(data)} 字节）：{rel}')
        if is_text_entry(rel) and not looks_binary(data):
            text = data.decode('utf-8', 'replace').lower()
            for bad in FORBIDDEN_TEXT:
                if bad in text:
                    raise PackageError(f'{rel} 出现旧命名 {bad!r}')
        elif rel == MANAGER_DST and not looks_binary(data):
            text = data.decode('utf-8', 'replace').lower()
            for bad in FORBIDDEN_TEXT:
                if bad in text:
                    raise PackageError(f'{rel} 出现旧命名 {bad!r}')
    total = sum(len(d) for d in entries.values())
    if total > MAX_TOTAL_BYTES:
        raise PackageError(f'安装包未压缩体积过大：{total} 字节')
    missing = [r for r in REQUIRED_ENTRIES if r not in entries]
    if missing:
        raise PackageError(f'安装包缺少条目：{missing}')


def zip_info(name: str, mode: int) -> zipfile.ZipInfo:
    """构造条目；mode 是权限位（如 0o700），类型位固定为普通文件。"""
    info = zipfile.ZipInfo(name, date_time=ZIP_DATE)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = ((MODE_REG_FILE | (mode & 0o777)) & 0xFFFF) << 16
    return info


def zip_mode(info: zipfile.ZipInfo) -> int:
    """读回条目的权限位（去掉类型位）。"""
    return (info.external_attr >> 16) & 0o777


def write_zip(out_path: Path, entries: dict, modes=None) -> None:
    """modes: {zip 内相对路径: 权限位}；未列出的条目写 0644。"""
    modes = dict(modes or {})
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_suffix(out_path.suffix + '.tmp')
    with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for rel in sorted(entries):
            zf.writestr(zip_info(rel, modes.get(rel, MODE_FILE)), entries[rel])
    tmp.replace(out_path)


def read_zip_entries(zip_path: Path) -> dict:
    with zipfile.ZipFile(zip_path) as zf:
        bad = zf.testzip()
        if bad is not None:
            raise PackageError(f'{zip_path.name} 损坏条目：{bad}')
        return {i.filename: zf.read(i.filename) for i in zf.infolist() if not i.is_dir()}


def build_install_zip(module_dir: Path, manager_src: Path, out_dir: Path, skeleton: bool) -> Path:
    entries = module_entries(module_dir)
    if skeleton:
        if MANAGER_DST not in entries:
            raise PackageError(f'骨架包缺少占位文件：{MANAGER_DST}')
        manager_note = '占位说明文本（骨架包，非可执行）'
    else:
        if not manager_src.is_file():
            raise PackageError(
                f'缺少 manager 二进制：{manager_src}\n'
                '  请先构建 arm64 的 manager 并放到 src/assets/manager，'
                '或使用 --skeleton 生成骨架包（不可用于实际开机自启）'
            )
        blob = manager_src.read_bytes()
        if not is_elf_aarch64(blob):
            raise PackageError(f'{manager_src} 不是 ELF64 小端 AArch64 可执行文件')
        entries[MANAGER_DST] = blob
        manager_note = f'{len(blob)} 字节 ELF64 AArch64'
    check_module_prop(entries)
    entries[MANIFEST_NAME] = build_manifest(entries)
    entries.setdefault(SKIP_MOUNT_NAME, b'')
    verify_manifest_bytes(entries[MANIFEST_NAME], entries)
    check_install_entries(entries)

    exec_names = tuple(n for n in EXEC_ENTRIES if n in entries)
    if skeleton:
        exec_names = tuple(n for n in exec_names if n != MANAGER_DST)  # 占位文本不给可执行位

    out_path = out_dir / f'{MODULE_ID}-{VERSION}.zip'
    write_zip(out_path, entries, {n: MODE_EXEC for n in exec_names})

    # 从产物重新校验，确保写出的包与内存一致
    written = read_zip_entries(out_path)
    verify_manifest_bytes(written[MANIFEST_NAME], written)
    check_install_entries(written)
    for need in REQUIRED_ENTRIES:
        if need not in written:
            raise PackageError(f'产物缺少条目：{need}')

    manifest_count = len(written[MANIFEST_NAME].decode().splitlines())
    print(f'[install] {out_path}')
    print(f'          entries={len(written)} manifest={manifest_count} '
          f'manager={manager_note} size={out_path.stat().st_size} bytes')
    return out_path


def collect_source_entries(root: Path) -> dict:
    entries = {}
    for name in SOURCE_ROOTS:
        target = root / name
        if not target.exists():
            continue
        paths = [target] if target.is_file() else sorted(target.rglob('*'))
        for path in paths:
            if path.is_dir():
                continue
            if path.is_symlink():
                continue
            rel = path.relative_to(root).as_posix()
            if rel.startswith(SOURCE_SKIP_PREFIXES):
                continue
            if any(part in SOURCE_SKIP_DIR_NAMES for part in path.parts):
                continue
            if path.suffix.lower() in SOURCE_BINARY_SUFFIXES:
                continue
            data = path.read_bytes()
            if len(data) > SOURCE_MAX_BYTES or looks_binary(data):
                continue
            entries[rel] = data
    return entries


def build_source_zip(root: Path, out_dir: Path) -> Path:
    # 每次打包都从权威目录重新读取 src/module（不缓存上一次的副本）
    entries = collect_source_entries(root)
    for need in ('README.md', 'src/package.py', 'src/module/module.prop',
                 'src/module/customize.sh', 'src/module/uninstall.sh',
                 'src/tests/installer_probe.py', 'LICENSE'):
        if need not in entries:
            raise PackageError(f'源码包缺少必需文件：{need}')
    for rel in entries:
        if rel.startswith('src/assets/'):
            raise PackageError(f'源码包不得包含二进制资产：{rel}')
    out_path = out_dir / f'{MODULE_ID}-{VERSION}-source.zip'
    modes = source_zip_modes(entries)
    write_zip(out_path, entries, modes)
    written = read_zip_entries(out_path)
    binaries = [rel for rel, data in written.items() if looks_binary(data)]
    if binaries:
        raise PackageError(f'源码包含有二进制：{binaries}')
    verify_source_zip(out_path, root)
    print(f'[source]  {out_path}')
    print(f'          entries={len(written)} size={out_path.stat().st_size} bytes')
    return out_path


def source_zip_modes(entries: dict) -> dict:
    """源码包条目权限映射：显式要求的可执行条目 0700，其余统一 0644（与本地 umask 无关）。"""
    return {rel: SOURCE_FILE_MODES.get(rel, MODE_FILE) for rel in entries}


def verify_source_zip(zip_path: Path, root: Path) -> None:
    """打包后逐字节复核：源码包内每个条目必须与磁盘当前内容完全一致，权限与映射一致。"""
    expected = collect_source_entries(root)
    with zipfile.ZipFile(zip_path) as zf:
        if zf.testzip() is not None:
            raise PackageError(f'{zip_path.name} 存在损坏条目')
        names = set(zf.namelist())
        modes = source_zip_modes(expected)
        for info in zf.infolist():
            if info.is_dir():
                continue
            want = modes.get(info.filename, MODE_FILE)
            got = zip_mode(info)
            if got != want:
                raise PackageError(
                    f'源码包条目权限不符：{info.filename} 应为 {want:04o}，实际 {got:04o}')
        if 'src/module/action.sh' in expected and \
                zip_mode(zf.getinfo('src/module/action.sh')) != 0o700:
            raise PackageError('源码包内 src/module/action.sh 必须为 0700')
        extra = sorted(names - set(expected))
        missing = sorted(set(expected) - names)
        if extra or missing:
            raise PackageError(f'源码包条目与磁盘不一致：多出={extra[:5]} 缺少={missing[:5]}')
        for name in sorted(names):
            disk = root / name
            if not disk.is_file():
                raise PackageError(f'源码包条目在磁盘上已不存在：{name}')
            if zf.read(name) != disk.read_bytes():
                raise PackageError(f'源码包内容与磁盘不一致：{name}')
    # 安装脚本必须与权威 src/module 逐字节一致，单独点名便于定位
    for rel in ('src/module/customize.sh', 'src/module/uninstall.sh', 'src/module/module.prop',
                'src/module/manifest.sha256'):
        if rel in expected and expected[rel] != (root / rel).read_bytes():
            raise PackageError(f'源码包内容与磁盘不一致：{rel}')


def check_module_manifest_fresh(module_dir: Path) -> None:
    """src/module/manifest.sha256 必须与当前源码树一致，否则源码包会带过期摘要。"""
    path = module_dir / MANIFEST_NAME
    if not path.is_file():
        raise PackageError(
            f'缺少 {path}；请先运行 python3 src/package.py --refresh-manifest')
    entries = module_entries(module_dir)
    try:
        verify_manifest_bytes(path.read_bytes(), entries)
    except PackageError as exc:
        raise PackageError(
            f'src/module/manifest.sha256 与当前源码树不一致（{exc}）；'
            '请先运行 python3 src/package.py --refresh-manifest 再打包') from exc


def refresh_module_manifest(module_dir: Path) -> Path:
    entries = module_entries(module_dir)
    manifest = build_manifest(entries)
    verify_manifest_bytes(manifest, entries)
    out = module_dir / MANIFEST_NAME
    out.write_bytes(manifest)
    print(f'[manifest] {out} entries={len(manifest.decode().splitlines())}')
    return out


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='NakedSB 打包')
    parser.add_argument('--out', default=str(DIST_DIR), help='输出目录（默认 dist/）')
    parser.add_argument('--skeleton', action='store_true',
                        help='骨架包：bin/manager 使用占位说明文本，不注入二进制')
    parser.add_argument('--refresh-manifest', action='store_true',
                        help='仅刷新 src/module/manifest.sha256 后退出')
    parser.add_argument('--install-only', action='store_true', help='只构建安装包')
    parser.add_argument('--source-only', action='store_true', help='只构建源码包')
    args = parser.parse_args(argv)

    try:
        if not args.skeleton:
            manager=SRC/'manager'
            dirty=subprocess.check_output(['gofmt','-l','.'],cwd=manager,text=True)
            if dirty.strip(): raise PackageError('请先运行 gofmt: '+dirty)
            subprocess.run(['go','vet','./...'],cwd=manager,check=True)
        if args.refresh_manifest:
            refresh_module_manifest(MODULE_DIR)
            return 0
        check_module_manifest_fresh(MODULE_DIR)
        out_dir = Path(args.out).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        install_zip = None
        source_zip = None
        if not args.source_only:
            install_zip = build_install_zip(MODULE_DIR, MANAGER_SRC, out_dir, args.skeleton)
        if not args.install_only:
            source_zip = build_source_zip(ROOT, out_dir)
        for path in (install_zip, source_zip):
            if path is not None:
                print(f'[sha256] {sha256_hex(path.read_bytes())}  {path.name}')
    except PackageError as exc:
        print(f'package: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
