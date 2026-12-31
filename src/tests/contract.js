#!/usr/bin/env node
/* NakedSB WebUI ↔ 真实管理器二进制 的离线契约测试。
 *
 * 用法: node src/tests/contract.js [manager_binary] [webroot_dir] [repo_root]
 *   manager_binary  Linux arm64 静态管理器（默认取 NAKEDSB_MANAGER 或
 *                   <repo>/src/assets/manager）；找不到且本机有 go 时自动编译到临时目录。
 *
 * 约束：
 *   - 管理器只在临时根目录里运行（NAKEDSB_ROOT=<mkdtemp>），不触碰 /data/adb。
 *   - PATH 置为不存在的目录，netrules 的 ip/iptables 一律不可用：不读写真实网络规则，
 *     也不做任何设备操作；本测试不调用 start/restart/stop/recover，不会拉起 daemon。
 *   - 不发起任何网络请求（update 只在未保存链接时验证其本地失败路径）。
 * 断言方向：真实管理器的 JSON 必须被 WebUI 的 bridge.js 正确解析与对账。
 */
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');
const { execFileSync } = require('child_process');

const ROOT_ARG = process.argv[3] && fs.existsSync(path.join(process.argv[3], 'src')) ? process.argv[3] : '';
const REPO = path.resolve(process.argv[4] || ROOT_ARG || path.join(__dirname, '..', '..'));
const BIN_ARG = process.argv[2] && !/\.js$/.test(process.argv[2]) ? path.resolve(process.argv[2]) : '';
const WEBROOT = path.resolve(process.argv[3] && fs.existsSync(path.join(process.argv[3], 'bridge.js')) ? process.argv[3] : path.join(REPO, 'src', 'module', 'webroot'));

let pass = 0;
const failures = [];
const notes = [];
function ok(name, cond, extra) {
  if (cond) { pass++; return; }
  failures.push(name + (extra ? ' :: ' + extra : ''));
  console.log('  FAIL ' + name + (extra ? ' :: ' + extra : ''));
}
function eq(name, actual, expected) {
  ok(name, JSON.stringify(actual) === JSON.stringify(expected), 'got ' + JSON.stringify(actual) + ' want ' + JSON.stringify(expected));
}
function note(text) { notes.push(text); console.log('  NOTE ' + text); }

// ── 加载 bridge.js（与 webroot_test.js 相同的沙箱） ─────────────
function loadBridge() {
  const bridgejs = fs.readFileSync(path.join(WEBROOT, 'bridge.js'), 'utf8');
  const sandbox = { console, setTimeout, clearTimeout, JSON, Math, Number, String, Array, Object, Error, Promise, TextEncoder, TextDecoder, atob, btoa, Date, Uint8Array, Buffer };
  sandbox.globalThis = sandbox;
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(bridgejs, sandbox, { filename: 'bridge.js' });
  return sandbox.NSB;
}
const NSB = loadBridge();

function resolveBinary() {
  if (BIN_ARG) return { bin: BIN_ARG, built: false };
  const env = process.env.NAKEDSB_MANAGER;
  if (env && fs.existsSync(env)) return { bin: path.resolve(env), built: false };
  const candidates = [
    path.join(REPO, 'src', 'assets', 'manager'),
    path.join(REPO, 'manager.bin'),
    path.join(REPO, 'src', 'manager', 'manager')
  ];
  for (const c of candidates) if (fs.existsSync(c)) return { bin: c, built: false };
  // 兜底：用本机 go 编译到临时目录（Linux arm64 静态二进制）。
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nsb-contract-build-'));
  const out = path.join(dir, 'manager');
  execFileSync('go', ['build', '-trimpath', '-ldflags=-s -w', '-o', out, '.'], {
    cwd: path.join(REPO, 'src', 'manager'),
    env: Object.assign({}, process.env, { CGO_ENABLED: '0', GOOS: 'linux', GOARCH: 'arm64' }),
    stdio: 'pipe', timeout: 300000
  });
  return { bin: out, built: true };
}

// ── 运行真实管理器 ────────────────────────────────────────────
function makeRunner(bin, root) {
  const env = {
    NAKEDSB_ROOT: root,
    // 不提供 ip / iptables / 其它外部命令：netrules 只能走只读降级路径，绝不改动系统网络。
    PATH: path.join(root, 'empty-path'),
    HOME: root,
    LANG: 'C'
  };
  fs.mkdirSync(env.PATH, { recursive: true });
  return function run(argv, extraEnv) {
    const res = { code: 0, stdout: '', stderr: '' };
    try {
      res.stdout = execFileSync(bin, argv, {
        env: Object.assign({}, env, extraEnv || {}),
        encoding: 'utf8', timeout: 45000, killSignal: 'SIGKILL', maxBuffer: 8 << 20
      });
    } catch (e) {
      res.code = typeof e.status === 'number' ? e.status : 1;
      res.stdout = String(e.stdout || '');
      res.stderr = String(e.stderr || '');
      if (e.signal) res.signal = e.signal;
    }
    return res;
  };
}

async function main() {
  const found = resolveBinary();
  const BIN = found.bin;
  ok('找到管理器二进制', fs.existsSync(BIN), BIN);
  ok('管理器二进制是 Linux aarch64 ELF', (function () {
    try {
      const fd = fs.openSync(BIN, 'r');
      const buf = Buffer.alloc(20);
      fs.readSync(fd, buf, 0, 20, 0);
      fs.closeSync(fd);
      return buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46 && buf[18] === 0xb7 && buf[19] === 0x00 && (buf[16] | (buf[17] << 8)) === 2;
    } catch (e) { return false; }
  })(), BIN + '（需要 Linux aarch64 ELF）');
  const rootA = fs.mkdtempSync(path.join(os.tmpdir(), 'nsb-contract-'));
  const rootB = fs.mkdtempSync(path.join(os.tmpdir(), 'nsb-contract-'));
  const runA = makeRunner(BIN, rootA);
  const runB = makeRunner(BIN, rootB);
  console.log('  二进制: ' + BIN + (found.built ? '（自动编译）' : ''));
  console.log('  临时根: ' + rootA);

  // ── 1. 版本 ───────────────────────────────────────────────
  const ver = runA(['version']);
  eq('version 退出码 0', ver.code, 0);
  const mgrVersion = (ver.stdout.trim().split(/\s+/)[1] || '');
  ok('version 输出形如 vX.Y.Z[-rcN]', /^v\d+\.\d+\.\d+(?:-rc\d+)?$/.test(mgrVersion), ver.stdout.trim());
  const appjs = fs.readFileSync(path.join(WEBROOT, 'app.js'), 'utf8');
  const uiVersion = (/'(\d+\.\d+\.\d+(?:-rc\d+)?)'/.exec(appjs) || [])[1] || '';
  ok('WebUI 显示版本形如 X.Y.Z[-rcN]', /^\d+\.\d+\.\d+(?:-rc\d+)?$/.test(uiVersion), uiVersion);
  if (uiVersion && mgrVersion) {
    const want = mgrVersion.replace(/^v/, '');
    eq('WebUI 与管理器版本一致', uiVersion,want);
  }

  // ── 2. 首装状态：status --json 必须被 parseStatus 接受 ───────
  const st0raw = runA(['status', '--json']);
  eq('status --json 退出码 0', st0raw.code, 0);
  const doc0 = JSON.parse(st0raw.stdout);
  const st0 = NSB.parseStatus(st0raw.stdout);
  ok('bridge.parseStatus 接受真实 status JSON', st0 !== null);
  eq('首装 health=stopped', st0.health, 'stopped');
  eq('首装 desired.running=false 且 scope=off', [st0.desired.running, st0.desired.scope, st0.desired.panel, st0.desired.uiScale], [false, 'off', false, 100]);
  ok('desired/actual 严格分离（键都存在）', 'running' in doc0.desired && 'core' in doc0.actual && 'network' in doc0.actual);
  ok('actual.listeners 四个布尔齐备', ['tcp4', 'udp4', 'tcp6', 'udp6'].every((k) => typeof doc0.actual.listeners[k] === 'boolean'));
  ok('status 带 revision / last_verified / monitors / retry', typeof doc0.revision === 'number' && typeof doc0.last_verified === 'number' && doc0.monitors && doc0.retry);

  // status.actual.panel：新版本必须给出布尔；缺失时 WebUI 只显示“未知”（记 pending）。
  if (typeof doc0.actual.panel === 'boolean') {
    pass++;
    eq('actual.panel 与 desired.panel 在首装时一致', doc0.actual.panel, false);
    eq('bridge 解析 actual.panel', st0.actual.panel, false);
  } else {
    note('status.actual.panel 尚未由管理器提供（WebUI 已按“未知”处理，字段就位后本项转为硬断言）');
    eq('实际面板状态缺失时 bridge 解析为 null（未知）', st0.actual.panel, null);
  }

  // 首装视图判定：核心未放置 → 未安装核心；配置未下载 → 尚无配置（不是校验失败）
  const coreErr0 = runA(['core-info', '--json']);
  ok('首装 core-info 退出码非 0', coreErr0.code !== 0, String(coreErr0.code));
  const coreErr0Info = NSB.parseError(coreErr0.stderr, coreErr0.code);
  eq('core-info 失败带 stage=core.inspect', coreErr0Info.stage, 'core.inspect');
  ok('core-info 失败带 cause 与 hint', !!coreErr0Info.cause && !!coreErr0Info.hint, JSON.stringify(coreErr0Info));
  const core0 = NSB.coreState({ ok: coreErr0.code === 0, doc: null, error: coreErr0Info });
  // 首装时 /data/adb/sing-box/bin 可能还不存在：报“核心父目录不可访问”(invalid) 或“核心不存在”(missing) 都不可用。
  eq('首装核心不可用且保留原因', [core0.available, ['missing', 'invalid'].indexOf(core0.state) >= 0, !!core0.error && /核心/.test(core0.error.cause)], [false, true, true]);
  const cfgErr0 = runA(['config-info', '--json']);
  ok('首装 config-info 退出码非 0', cfgErr0.code !== 0, String(cfgErr0.code));
  const cfgErr0Info = NSB.parseError(cfgErr0.stderr, cfgErr0.code);
  eq('config-info 失败带 stage=config.read', cfgErr0Info.stage, 'config.read');
  const cfgState0 = NSB.configState({ sourceSaved: st0.config.sourceSaved, downloaded: st0.config.updatedAt > 0, infoOk: false, error: cfgErr0Info });
  eq('首装配置判定为“尚无配置”而不是校验失败', [cfgState0.key, cfgState0.available], ['empty', false]);
  const view0 = NSB.deriveView(st0, null);
  eq('首装 deriveView 为 stopped（由 UI 继续判核心/配置缺失）', view0.health, 'stopped');

  eq('新安装默认 hybrid', st0.desired.mode, 'hybrid');
  for(const mode of ['tproxy','hybrid']){
    const saved=runA(['mode',mode]);eq('离线切换 '+mode,saved.code,0);
    const read=NSB.parseStatus(runA(['status','--json']).stdout);
    eq('模式真实回读 '+mode,[read.desired.mode,read.desired.running,read.actual.core],[mode,false,'stopped']);
    eq('模式真实对账 '+mode,NSB.verifyOutcome('mode',mode,read,null).met,true);
  }
  ok('拒绝错误模式',runA(['mode','auto']).code!==0);
  // ── 3. doctor --json ─────────────────────────────────────
  const doc0r = runA(['doctor', '--json']);
  const docRep = NSB.parseDoctor(doc0r.stdout);
  ok('bridge.parseDoctor 接受真实 doctor JSON（未就绪时退出码非 0）', docRep !== null && doc0r.code !== 0, 'code=' + doc0r.code);
  ok('doctor 报告 daemon 未运行', docRep.daemon === false);
  ok('doctor 检查项非空且字段完整', docRep.checks.length > 0 && docRep.checks.every((c) => c.name && typeof c.ok === 'boolean'), JSON.stringify(docRep.checks.slice(0, 2)));
  ok('doctor 带 generated_at 与 ready', typeof docRep.generatedAt === 'number' && docRep.generatedAt > 0 && typeof docRep.ready === 'boolean');

  // ── 4. 未保存链接时 update 的本地失败路径（不发起网络请求） ────
  const upd = runB(['update']);
  ok('无链接时 update 失败（非 0 退出）', upd.code !== 0, String(upd.code));
  const updErr = NSB.parseError(upd.stderr, upd.code);
  eq('update 失败 stage=config.download', updErr.stage, 'config.download');
  ok('update 失败带 cause/hint，retryable 可解析', !!updErr.cause && !!updErr.hint && typeof updErr.retryable === 'boolean', JSON.stringify(updErr));
  ok('update 失败不写 config.json', !fs.existsSync(path.join(rootB, 'data', 'adb', 'sing-box', 'config', 'config.json')));

  // ── 5. 离线写命令 + 真实对账（verifyOutcome 对真实输出必须成立） ──
  const before = NSB.snapStatus(st0);
  const saveArg = NSB.b64urlEncode('https://sub.example.invalid/config.json');
  const appsArg = NSB.encodeApps([{ package: 'org.example.browser', uid: 10121, user: 0 }]).arg;

  // 5a. 不依赖包服务/核心的离线写：应全部成功并落盘意图。
  const happyCases = [
    { name: 'autostart on', argv: ['autostart', 'on'], kind: 'autostart', arg: 'on' },
    { name: 'auto-update on', argv: ['auto-update', 'on'], kind: 'auto-update', arg: 'on' },
    { name: 'ui-scale set 110', argv: ['ui-scale', 'set', '110'], kind: null },
    { name: 'scope all', argv: ['scope', 'all'], kind: 'scope', arg: 'all' },
    { name: 'save-url', argv: ['save-url', saveArg], kind: 'save-url', arg: saveArg }
  ];
  let snap = before;
  for (const c of happyCases) {
    const r = runA(c.argv);
    eq('离线写 ' + c.name + ' 退出码 0', r.code, 0);
    ok('离线写 ' + c.name + ' 不以 daemon 未运行作为失败', !/^stage=client/m.test(r.stderr), r.stderr);
    const stRaw = runA(['status', '--json']);
    const st = NSB.parseStatus(stRaw.stdout);
    ok('写后 status 可解析（' + c.name + '）', st !== null);
    if (c.kind) {
      const v = NSB.verifyOutcome(c.kind, c.arg, st, snap);
      eq('对账：' + c.name + ' 真实状态判定为达成', [v.met, v.skipped], [true, false]);
      if (c.kind === 'scope') {
        eq('对账：' + c.name + ' 未运行时只保存意图（pending 说明）', !!v.pending, true);
      }
    }
    snap = NSB.snapStatus(st);
  }

  // 5b. panel 开关：离线只持久化期望；控制接口要等核心运行才真正监听，
  //     不能谎报已服务。
  {
    const r = runA(['panel', 'on']);
    eq('panel on 退出码 0', r.code, 0);
    const st = NSB.parseStatus(runA(['status', '--json']).stdout);
    eq('panel on 后 desired.panel=true', st.desired.panel, true);
    eq('panel on 后 actual.panel=false（无核心监听，诚实报告）', st.actual.panel, false);
    const vp = NSB.verifyOutcome('panel', 'on', st, snap);
    eq('对账：panel on 不谎报已服务', vp.met, false);
    snap = NSB.snapStatus(st);
  }

  // 5c. scope-apps 在沙箱（无 /system/bin/cmd）必须 fail-closed、不改写范围；
  //     真机与单测（packages_test.go 注入 runner）覆盖通过路径。
  {
    const r = runA(['scope-apps', appsArg]);
    eq('scope-apps 无包服务时退出码非 0（fail-closed）', r.code !== 0, true);
    ok('scope-apps 失败指向包归属（packages）', /packages\.(read|invalid|missing|uid_changed|shared_uid)/.test(r.stderr), r.stderr);
    const st = NSB.parseStatus(runA(['status', '--json']).stdout);
    eq('scope-apps 失败后范围不被改写', st.desired.scope, 'all');
    snap = NSB.snapStatus(st);
  }

  const stAfter = NSB.parseStatus(runA(['status', '--json']).stdout);
  eq('多次离线写后 desired 全部落盘', [stAfter.desired.autostart, stAfter.desired.autoUpdate, stAfter.desired.panel, stAfter.desired.uiScale], [true, true, true, 110]);
  eq('scope-apps 无包服务时范围保持 all（uid 路径由单测覆盖）', stAfter.desired.scope, 'all');
  ok('save-url 后 source_saved=true 且 remote 已脱敏展示', stAfter.config.sourceSaved === true && stAfter.config.remote.length > 0, stAfter.config.remote);
  eq('离线写不启动核心（actual.core 仍为 stopped）', stAfter.actual.core, 'stopped');
  eq('离线写不安装接管（desired.running 仍为 false）', stAfter.desired.running, false);
  if (typeof doc0.actual.panel === 'boolean') {
    eq('无核心运行时 actual.panel=false', stAfter.actual.panel, false);
  }

  // 重复保存同一个链接：字段不变，仍是成功（不误报失败）
  const dupSave = runA(['save-url', saveArg]);
  eq('重复保存同一链接退出码 0', dupSave.code, 0);
  const stDup = NSB.parseStatus(runA(['status', '--json']).stdout);
  const vDup = NSB.verifyOutcome('save-url', saveArg, stDup, NSB.snapStatus(stAfter));
  eq('对账：重复保存同一链接不误报失败', vDup.met, true);

  // 写入后状态里不出现密钥类字段
  const stateFile = path.join(rootA, 'data', 'adb', 'sing-box', 'run', 'state.json');
  if (fs.existsSync(stateFile)) {
    const stateText = fs.readFileSync(stateFile, 'utf8');
    ok('state.json 不含密钥字段', !/panel_secret|"secret"|panel\.key/i.test(stateText));
    // scope-apps 在沙箱因无包服务 fail-closed，不会写入受管应用条目；
    // 条目正确落盘由 packages_test.go 单测覆盖（注入 runner）。
    note('state.json 受管应用条目由 packages_test.go 单测覆盖（沙箱无包服务）');
  } else {
    ok('生成 state.json', false, stateFile);
  }

  // ── 6. 日志与 panel-secret 在无 daemon 时的表现 ────────────────
  const logs = runA(['logs', '--category', 'core', '--tail', '5']);
  eq('logs 在无 daemon 时退出码 0', logs.code, 0);
  eq('logs 输出可被 parseLogs 解析（无日志时为空）', NSB.parseLogs(logs.stdout).length, 0);
  const logs2 = runA(['logs', '--category', 'service', '--tail', '50']);
  ok('service 日志可解析且行格式正确', logs2.code === 0 && NSB.parseLogs(logs2.stdout).every((e) => typeof e.msg === 'string' && e.msg.length > 0), logs2.stdout.slice(0, 200));

  const secret = runA(['panel-secret']);
  ok('无 daemon 时 panel-secret 失败（不返回密钥）', secret.code !== 0, String(secret.code));
  ok('panel-secret 失败输出不含密钥', !/panel_secret=/.test(secret.stdout + secret.stderr), secret.stdout);
  const secErr = NSB.parseError(secret.stderr, secret.code);
  ok('panel-secret 失败被 parseError 解析（stage/cause/hint）', !!secErr.stage && !!secErr.cause && !!secErr.hint, JSON.stringify(secErr));
  eq('panel-secret 失败指向需要运行中的管理器', secErr.kind === 'no_daemon' || secErr.stage === 'client', true);

  // ── 7. 非法参数：管理器必须拒绝 ────────────────────────────
  const bad = runA(['scope-apps', 'not-base64!!']);
  ok('管理器拒绝非法 scope-apps 参数', bad.code !== 0);
  eq('非法参数 stage=cli', NSB.parseError(bad.stderr, bad.code).stage, 'cli');

  // ── 8. v0.3.0 新 verb 的离线契约 ─────────────────────────────
  // 新 verb 由后端并行实现：落地前记为 pending note（硬断言在落地后自动生效），
  // WebUI 侧已按契约接线（见 webroot_test.js 15.x）。probe/core-list 会读取设备目录或发起
  // 本机/外网连接，本契约测试不调用；这里只验证纯本地状态写入与对账。
  {
    const tetherOn = runA(['tether', 'on']);
    if (tetherOn.code === 0) {
      const stT = NSB.parseStatus(runA(['status', '--json']).stdout);
      eq('tether on 后 desired.tether=true', stT.desired.tether, true);
      eq('对账：tether on 达成', NSB.verifyOutcome('tether', 'on', stT, snap).met, true);
      const tetherOff = runA(['tether', 'off']);
      eq('tether off 退出码 0', tetherOff.code, 0);
      const stT2 = NSB.parseStatus(runA(['status', '--json']).stdout);
      eq('tether off 后 desired.tether=false', stT2.desired.tether, false);
      eq('对账：tether off 达成', NSB.verifyOutcome('tether', 'off', stT2, NSB.snapStatus(stT)).met, true);
      snap = NSB.snapStatus(stT2);
    } else {
      note('管理器尚未实现 tether（v0.3.0 后端并行中）：WebUI 已按契约接线，verb 落地后本项转为硬断言');
    }
    // scope exclude：没有已保存 UID 条目时必须拒绝（沙箱无包服务，无法保存条目）。
    const ex = runA(['scope', 'exclude']);
    if (ex.code !== 0) {
      const exErr = NSB.parseError(ex.stderr, ex.code);
      ok('scope exclude 无条目时被拒绝并带原因', !!exErr.cause, JSON.stringify(exErr));
    } else {
      const stEx = NSB.parseStatus(runA(['status', '--json']).stdout);
      eq('scope exclude 空列表归一到全部应用', stEx.desired.scope, 'all');
    }
    if (!tetherOn.code) {
      note('probe / core-list / core-install 不在契约测试中调用（会读设备目录或发起连接）；由 netrules/config 单测与真机核对覆盖');
    }
  }

  // ── 8. 临时根目录之外未被触碰 ─────────────────────────────────
  ok('未创建 /data/adb（临时根隔离生效）', !fs.existsSync('/data/adb/sing-box') || process.env.NAKEDSB_ALLOW_REAL_ROOT === '1');

  // ── 输出 ────────────────────────────────────────────────
  console.log('\n' + (failures.length ? 'FAILURES: ' + failures.length : 'ALL PASS') + ' · ' + pass + ' assertions passed' + (notes.length ? ' · ' + notes.length + ' pending note(s)' : ''));
  if (failures.length) console.log(failures.map((f) => ' - ' + f).join('\n'));
  for (const dir of [rootA, rootB]) { try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) { /* noop */ } }
  process.exit(failures.length ? 1 : 0);
}

// compareRc 比较两个 X.Y.Z-rcN 版本：返回 <0 表示 a 比 b 旧。
function compareRc(a, b) {
  function key(v) {
    const m = /^(\d+)\.(\d+)\.(\d+)(?:-rc(\d+))?$/.exec(String(v || '').replace(/^v/, ''));
    if (!m) return [0, 0, 0, 0];
    return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] ? Number(m[4]) : 9999];
  }
  const x = key(a), y = key(b);
  for (let i = 0; i < 4; i++) if (x[i] !== y[i]) return x[i] - y[i];
  return 0;
}

main().catch((e) => { console.error('CONTRACT CRASH', e); process.exit(2); });
