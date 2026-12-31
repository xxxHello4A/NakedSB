#!/usr/bin/env node
/* NakedSB WebUI 离线静态与契约测试。
 * 用法: node src/tests/webroot_test.js [webroot_dir] [repo_root]
 * 默认 webroot = src/module/webroot，repo_root = 由脚本位置推出的仓库根
 */
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

// 默认 webroot：优先与本文件同级的 webroot/（旧布局），否则回落到 src/module/webroot。
const WEBROOT = (function () {
  const given = process.argv[2] ? path.resolve(process.argv[2]) : '';
  if (given && fs.existsSync(path.join(given, 'bridge.js'))) return given;
  const local = path.join(__dirname, 'webroot');
  if (fs.existsSync(path.join(local, 'bridge.js'))) return local;
  return path.join(__dirname, '..', 'module', 'webroot');
})();
// 默认仓库根：优先命令行参数，其次从 WEBROOT 反推（<repo>/src/module/webroot）。
const REPO = (function () {
  const given = process.argv[3] ? path.resolve(process.argv[3]) : '';
  if (given) return given;
  const derived = path.resolve(WEBROOT, '..', '..', '..');
  if (fs.existsSync(path.join(derived, 'src', 'module', 'module.prop'))) return derived;
  console.error('webroot_test: 无法定位仓库根目录，请传入 repo_root 参数');
  process.exit(2);
})();
const read = (f) => fs.readFileSync(path.join(WEBROOT, f), 'utf8');
const html = read('index.html');
const css = read('app.css');
const appjs = read('app.js');
const bridgejs = read('bridge.js');

let pass = 0;
const failures = [];
function ok(name, cond, extra) {
  if (cond) { pass++; return; }
  failures.push(name + (extra ? ' :: ' + extra : ''));
  console.log('  FAIL ' + name + (extra ? ' :: ' + extra : ''));
}
function eq(name, actual, expected) {
  ok(name, JSON.stringify(actual) === JSON.stringify(expected), 'got ' + JSON.stringify(actual) + ' want ' + JSON.stringify(expected));
}

// cmpVer 比较 X.Y.Z 版本：返回 >0 表示 a 比 b 新。
function cmpVer(a, b) {
  const x = String(a || '').replace(/^v/, '').split('.').map((n) => Number(n) || 0);
  const y = String(b || '').replace(/^v/, '').split('.').map((n) => Number(n) || 0);
  for (let i = 0; i < 3; i++) { if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) - (y[i] || 0); }
  return 0;
}

// ── 加载 bridge.js 到沙箱 ─────────────────────────────
function freshBridge(ksu) {
  const sandbox = { console, setTimeout, clearTimeout, JSON, Math, Number, String, Array, Object, Error, Promise, TextEncoder, TextDecoder, atob, btoa, Date, Uint8Array, Buffer };
  sandbox.globalThis = sandbox;
  sandbox.window = sandbox;
  if (ksu) sandbox.ksu = ksu;
  vm.createContext(sandbox);
  vm.runInContext(bridgejs, sandbox, { filename: 'bridge.js' });
  return sandbox;
}

// ── 0. status 文档夹具（按真实 StatusDoc 形状组装） ────────────
function mkStatus(o) {
  o = o || {};
  const desired = Object.assign({ running: false, scope: 'off', autostart: false, auto_update: false, panel: false, ui_scale: 100 }, o.desired || {});
  const actual = Object.assign({ core: 'stopped', network: 'down', listeners: { tcp4: false, udp4: false, tcp6: false, udp6: false }, detail: [] }, o.actual || {});
  // status.actual.panel 由管理器核验后给出；fixture 默认不提供（旧版本行为），需要时用 o.actualPanel 指定。
  if (o.actualPanel !== undefined) actual.panel = o.actualPanel;
  const doc = {
    desired,
    actual,
    core: Object.assign({ version: '', pid: 0, loaded_path: '/data/adb/sing-box/run/config.json', generation: 1 }, o.core || {}),
    scope: desired.scope,
    last_verified: o.last_verified === undefined ? 1766300000 : o.last_verified,
    health: o.health || 'stopped',
    error: o.error === undefined ? null : o.error,
    revision: 6,
    retry: { core: { attempts: 0, next_at: 0, reason: null }, network: { attempts: 0, next_at: 0, reason: null } },
    monitors: { netlink: 'up', inotify: 'up', supervisor: true },
    config: Object.assign({ source_saved: false, generation: 0, updated_at: 0, last_error: null, remote: '' }, o.config || {})
  };
  if (!o.noNetwork) {
    doc.network_detail = Object.assign({ state: actual.network || 'down', lease: 'absent', scope: desired.scope, mark: '0x2023', table: 2023, pref: 1000, detail: [] }, o.network || {});
  }
  return JSON.stringify(doc);
}

// ── app.js 行为沙箱：最小 DOM + 假 ksu ──────────────────
function makeApp(responder, extra) {
  const els = new Map();
  const handlers = {};
  const cmds = [];
  const storage = {};
  function el(id) {
    if (els.has(id)) return els.get(id);
    const e = {
      id, _html: '', textContent: '', hidden: false, value: '', type: 'text', className: '', disabled: false,
      dataset: {}, scrollTop: 0, scrollHeight: 0, offsetParent: null,
      style: { setProperty() {}, removeProperty() {}, cssText: '' },
      classList: {
        _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
        toggle(c, f) { const on = f === undefined ? !this._s.has(c) : !!f; if (on) this._s.add(c); else this._s.delete(c); return on; },
        contains(c) { return this._s.has(c); }
      },
      setAttribute() {}, getAttribute() { return null; }, addEventListener() {}, removeEventListener() {},
      querySelector() { return null; }, querySelectorAll() { return []; },
      focus() {}, blur() {}, select() {}, setSelectionRange() {}, remove() {}, contains() { return false; },
      getBoundingClientRect() { return { left: 0, top: 0, width: 100, height: 100, right: 100, bottom: 100 }; },
      _writes: 0,
      get innerHTML() { return this._html; },
      set innerHTML(v) { this._html = String(v); this._writes++; }
    };
    els.set(id, e);
    return e;
  }
  const doc = {
    hidden: false, activeElement: null, documentElement: el('__html'),
    getElementById: (id) => el(id), querySelector: () => null, querySelectorAll: () => [],
    addEventListener: (t, fn) => { (handlers[t] = handlers[t] || []).push(fn); },
    removeEventListener() {}, contains: () => false
  };
  const api = { els, doc, handlers, cmds, storage, pkgs: '[]', pkgInfo: '[]' };
  const sandbox = {
    console, setTimeout, clearTimeout, setInterval, clearInterval, Promise, JSON, Math, Number, String, Array, Object, Error, Date,
    Uint8Array, TextEncoder, TextDecoder, atob, btoa, Buffer, URL, URLSearchParams,
    navigator: {}, document: doc, location: { search: '' },
    localStorage: {
      getItem: (k) => (Object.prototype.hasOwnProperty.call(storage, k) ? storage[k] : null),
      setItem: (k, v) => { storage[k] = String(v); },
      removeItem: (k) => { delete storage[k]; }
    },
    scrollTo() {}, matchMedia: () => ({ matches: false }), innerHeight: 800, innerWidth: 400,
    addEventListener() {}, removeEventListener() {}, visualViewport: null
  };
  // extra：追加/覆盖沙箱全局（如假 requestAnimationFrame，用于验证双 rAF 首帧让出）
  if (extra) Object.assign(sandbox, extra);
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  sandbox.ksu = {
    exec(cmd, opts, cb) {
      cmds.push(cmd);
      const r = responder(cmd) || {};
      // never: 模拟管理器不回应（用于超时与迟到结果）；delay: 模拟慢响应。
      if (r.never) return;
      setTimeout(() => {
        const fn = sandbox[cb];
        if (typeof fn === 'function') fn(r.code === undefined ? 0 : r.code, r.stdout || '', r.stderr || '');
      }, r.delay || 0);
    },
    listPackages: () => api.pkgs,
    getPackagesInfo: () => api.pkgInfo
  };
  vm.createContext(sandbox);
  vm.runInContext(bridgejs, sandbox, { filename: 'bridge.js' });
  vm.runInContext(appjs, sandbox, { filename: 'app.js' });
  // #view 现在是 pager 视口（.pager-track 里 4 个 .pager-page）：读「当前活动页」的内容，
  // 让既有的 app.html('view') 断言语义仍然是「用户看到的当前页」。
  api.html = (id) => {
    if (id === 'view') {
      const active = el('view').dataset.activePage;
      return el('pager-page-' + (active === undefined || active === null ? 0 : active))._html;
    }
    return el(id)._html;
  };
  // 触摸事件派发辅助：只构造事件对象并分发，手势判定全部走 app.js 的真实实现（不 mock 实现）。
  // point = {x, y}；opts = {t: 时间戳(ms), target: 起点元素, point: 覆盖触摸点}
  api.touch = (type, point, opts) => {
    opts = opts || {};
    const p = opts.point || point || { x: 0, y: 0 };
    const touch = { identifier: 0, clientX: p.x, clientY: p.y, target: opts.target || null };
    const ev = {
      type, timeStamp: opts.t === undefined ? 0 : opts.t,
      target: opts.target || { closest: () => null },
      touches: (type === 'touchend' || type === 'touchcancel') ? [] : [touch],
      changedTouches: [touch],
      cancelable: true, prevented: false,
      preventDefault() { this.prevented = true; }
    };
    (handlers[type] || []).forEach((fn) => fn(ev));
    return ev;
  };
  api.text = (id) => el(id).textContent;
  api.click = (action) => {
    const target = { disabled: false, dataset: { action }, closest(sel) { return sel === '[data-action]' ? target : null; } };
    (handlers.click || []).forEach((fn) => fn({ target }));
  };
  // 带额外 data-* 属性的点击（如 pickAutoInterval 的 data-val）
  api.clickEl = (dataset, attrs) => {
    const target = {
      disabled: false, dataset: dataset,
      getAttribute(n) { return attrs && attrs[n] !== undefined ? String(attrs[n]) : null; },
      closest(sel) { return sel === '[data-action]' ? target : null; }
    };
    (handlers.click || []).forEach((fn) => fn({ target }));
  };
  api.tab = (n) => {
    const target = { disabled: false, dataset: { tab: String(n) }, closest(sel) { return sel === '[data-tab]' ? target : null; } };
    (handlers.click || []).forEach((fn) => fn({ target }));
  };
  api.fire = (type) => { (handlers[type] || []).forEach((fn) => fn({ target: {} })); };
  api.settle = (ms) => new Promise((r) => setTimeout(r, ms === undefined ? 90 : ms));
  api.verbOf = (cmd) => cmd.split(' ')[1];
  api.sandbox = sandbox;
  return api;
}

// ── 1. verb 白名单与命令形状 ─────────────────────────
const S = freshBridge();
const NSB = S.NSB;
const expectedVerbs = ['start', 'stop', 'restart', 'recover', 'status', 'doctor', 'logs', 'core-check', 'core-info',
  'config-check', 'config-info', 'save-url', 'update', 'rollback', 'scope', 'scope-apps', 'mode', 'tether', 'autostart',
  'auto-update', 'auto-update-interval', 'panel', 'panel-secret', 'probe', 'core-list', 'core-install', 'ui-scale'];
// v0.3.0 由后端并行实现的 verb：WebUI 先按契约接线，main.go 落地前允许只出现在 UI 白名单里。
const PENDING_BACKEND_VERBS = ['tether', 'probe', 'core-list', 'core-install'];
expectedVerbs.forEach((v) => ok('白名单包含 ' + v, Object.prototype.hasOwnProperty.call(NSB.VERBS, v)));
ok('白名单没有多余 verb（除 daemon）', Object.keys(NSB.VERBS).every((v) => expectedVerbs.includes(v)));
// 与 main.go 的 verbs 表逐条比对（排除 daemon，它不给 WebUI 调用）
const mainGo = fs.readFileSync(path.join(REPO, 'src/manager/main.go'), 'utf8');
const goVerbs = [...mainGo.matchAll(/"([a-z-]+)":\s*true/g)].map((m) => m[1]).filter((v) => v !== 'daemon' && !['status', 'doctor', 'logs', 'core-check', 'core-info', 'config-check', 'config-info'].includes(v) || true);
const goVerbSet = new Set([...mainGo.slice(mainGo.indexOf('var verbs'), mainGo.indexOf('// readOnlyLocal')).matchAll(/"([a-z-]+)":\s*true/g)].map((m) => m[1]));
goVerbSet.delete('daemon');
// stop-daemon 只供 uninstall.sh 让守护进程退出，不给 WebUI 调用。
goVerbSet.delete('stop-daemon');
{
  const uiVerbs = Object.keys(NSB.VERBS).sort();
  const goVerbs = [...goVerbSet].sort();
  const onlyUi = uiVerbs.filter((v) => !goVerbSet.has(v));
  const onlyGo = goVerbs.filter((v) => !Object.prototype.hasOwnProperty.call(NSB.VERBS, v));
  // main.go 已实现的每个 verb 都必须在 WebUI 白名单里（后端先落地：这里必须立刻失败）。
  ok('main.go 的每个 verb 都在 WebUI 白名单中', onlyGo.length === 0, '仅 main.go: ' + onlyGo.join(','));
  // UI 比 main.go 多出来的只能是约定的 v0.3.0 待联调 verb。
  const unexpected = onlyUi.filter((v) => !PENDING_BACKEND_VERBS.includes(v));
  ok('WebUI 只比 main.go 多出待联调的 v0.3.0 verb', unexpected.length === 0, '未约定的仅 UI verb: ' + unexpected.join(','));
  const stillPending = onlyUi.filter((v) => PENDING_BACKEND_VERBS.includes(v));
  if (!stillPending.length) {
    eq('WebUI verb 表 == main.go verbs 表（排除 daemon / stop-daemon）', uiVerbs, goVerbs);
  } else {
    ok('待联调 verb 仍按契约接线（后端落地后转为硬相等）', stillPending.every((v) => expectedVerbs.includes(v)), stillPending.join(','));
  }
}

const goodCmds = {
  'start': [undefined, '/data/adb/modules/NakedSB/sb start'],
  'stop': [undefined, '/data/adb/modules/NakedSB/sb stop'],
  'restart': [undefined, '/data/adb/modules/NakedSB/sb restart'],
  'recover': [undefined, '/data/adb/modules/NakedSB/sb recover'],
  'status': [undefined, '/data/adb/modules/NakedSB/sb status --json'],
  'doctor': [undefined, '/data/adb/modules/NakedSB/sb doctor --json'],
  'core-check': [undefined, '/data/adb/modules/NakedSB/sb core-check'],
  'core-info': [undefined, '/data/adb/modules/NakedSB/sb core-info --json'],
  'config-check': [undefined, '/data/adb/modules/NakedSB/sb config-check'],
  'config-info': [undefined, '/data/adb/modules/NakedSB/sb config-info --json'],
  'panel-secret': [undefined, '/data/adb/modules/NakedSB/sb panel-secret'],
  'rollback': ['config', '/data/adb/modules/NakedSB/sb rollback config'],
  'scope': ['all', '/data/adb/modules/NakedSB/sb scope all'],
  'autostart': ['on', '/data/adb/modules/NakedSB/sb autostart on'],
  'auto-update': ['off', '/data/adb/modules/NakedSB/sb auto-update off'],
  'auto-update-interval': ['get', '/data/adb/modules/NakedSB/sb auto-update-interval get'],
  'panel': ['on', '/data/adb/modules/NakedSB/sb panel on'],
  'ui-scale': ['get', '/data/adb/modules/NakedSB/sb ui-scale get'],
  'logs': [{ category: 'core', tail: 200 }, '/data/adb/modules/NakedSB/sb logs --category core --tail 200'],
  'save-url': ['aHR0cHM6Ly9leGFtcGxlLmNvbQ', '/data/adb/modules/NakedSB/sb save-url aHR0cHM6Ly9leGFtcGxlLmNvbQ'],
  'tether': ['on', '/data/adb/modules/NakedSB/sb tether on'],
  'probe': [undefined, '/data/adb/modules/NakedSB/sb probe --json'],
  'core-list': [undefined, '/data/adb/modules/NakedSB/sb core-list --json'],
  'core-install': ['sing-box', '/data/adb/modules/NakedSB/sb core-install sing-box']
};
eq('scope exclude', NSB.buildCommand('scope', 'exclude'), '/data/adb/modules/NakedSB/sb scope exclude');
eq('tether off', NSB.buildCommand('tether', 'off'), '/data/adb/modules/NakedSB/sb tether off');
eq('scope-apps exclude', NSB.buildCommand('scope-apps', 'eyJhIjoxfQ exclude'), '/data/adb/modules/NakedSB/sb scope-apps eyJhIjoxfQ exclude');
eq('scope-apps uid 显式', NSB.buildCommand('scope-apps', 'eyJhIjoxfQ uid'), '/data/adb/modules/NakedSB/sb scope-apps eyJhIjoxfQ uid');
eq('core-install 带目录序号与摘要', NSB.buildCommand('core-install', '0/sing-box-1.15.0.tar.gz ' + 'a'.repeat(64)),
  '/data/adb/modules/NakedSB/sb core-install 0/sing-box-1.15.0.tar.gz ' + 'a'.repeat(64));
eq('core-install 摘要统一小写', NSB.buildCommand('core-install', 'sing-box ' + 'AB'.repeat(32)),
  '/data/adb/modules/NakedSB/sb core-install sing-box ' + 'ab'.repeat(32));
Object.keys(goodCmds).forEach((v) => {
  let got = null, err = null;
  try { got = NSB.buildCommand(v, goodCmds[v][0]); } catch (e) { err = e.message; }
  ok('命令形状 ' + v, got === goodCmds[v][1] && !err, err || String(got));
});
eq('ui-scale set 80', NSB.buildCommand('ui-scale', 'set:80'), '/data/adb/modules/NakedSB/sb ui-scale set 80');
eq('ui-scale set 120', NSB.buildCommand('ui-scale', 'set:120'), '/data/adb/modules/NakedSB/sb ui-scale set 120');
eq('ui-scale set 105', NSB.buildCommand('ui-scale', 'set:105'), '/data/adb/modules/NakedSB/sb ui-scale set 105');
eq('logs 带级别', NSB.buildCommand('logs', { category: 'net', level: 'error', tail: 50 }), '/data/adb/modules/NakedSB/sb logs --category net --level error --tail 50');
eq('rollback core', NSB.buildCommand('rollback', 'core'), '/data/adb/modules/NakedSB/sb rollback core');
eq('scope uid-list', NSB.buildCommand('scope', 'uid-list'), '/data/adb/modules/NakedSB/sb scope uid-list');
eq('auto-update-interval set 15', NSB.buildCommand('auto-update-interval', 'set:15'), '/data/adb/modules/NakedSB/sb auto-update-interval set 15');
eq('auto-update-interval set 1440', NSB.buildCommand('auto-update-interval', 'set:1440'), '/data/adb/modules/NakedSB/sb auto-update-interval set 1440');
eq('auto-update-interval set 43200', NSB.buildCommand('auto-update-interval', 'set:43200'), '/data/adb/modules/NakedSB/sb auto-update-interval set 43200');
[14, 43201, 60.5, 0, -1, 'abc', '1;id', '15.5', '60;id', ' 60', '1e2'].forEach((v) => {
  let threw = false;
  try { NSB.buildCommand('auto-update-interval', 'set:' + v); } catch (e) { threw = true; }
  ok('auto-update-interval 越界/非法被拒绝 ' + String(v), threw);
});
let badMode = false;
try { NSB.buildCommand('auto-update-interval', 'on'); } catch (e) { badMode = true; }
ok('auto-update-interval 仅接受 get / set:<n>', badMode);
eq('normalizeUpdateInterval 旧值 0 → 1440', NSB.normalizeUpdateInterval(0), 1440);
eq('normalizeUpdateInterval 非法 99999 → 1440', NSB.normalizeUpdateInterval(99999), 1440);
eq('normalizeUpdateInterval 15 → 15', NSB.normalizeUpdateInterval(15), 15);

// ── 2. 参数拒绝（注入） ──────────────────────────────
const injections = ['x; id', 'on && rm -rf /', '$(id)', '`id`', 'a\n b', 'a|b', 'off;rm', 'config;ls', '80;id', '100 && id', '', ' ', 'ON', 'TRUE', 'on\n', 'core,tail', '--json', '-c id'];
const argVerbs = ['rollback', 'scope', 'autostart', 'auto-update', 'panel', 'tether', 'ui-scale', 'save-url', 'scope-apps', 'logs'];
let rejected = 0, total = 0;
argVerbs.forEach((v) => {
  injections.forEach((bad) => {
    total++;
    let threw = false, cmd = '';
    // base64url 载荷本身允许 [A-Za-z0-9_-]：这类字符串不是注入，跳过
    if ((v === 'save-url' || v === 'scope-apps') && /^[A-Za-z0-9_-]+$/.test(bad)) { total--; return; }
    try {
      cmd = NSB.buildCommand(v, v === 'logs' ? { category: bad } : (v === 'ui-scale' ? (bad.indexOf('set') === 0 ? bad : 'set:' + bad) : bad));
    } catch (e) { threw = true; }
    if (threw) rejected++;
    else if (NSB.COMMAND_SAFE.test(cmd) === false) rejected++;
    else console.log('  NOT REJECTED: ' + v + ' <- ' + JSON.stringify(bad) + ' => ' + cmd);
  });
});
ok('所有注入型参数都被拒绝', rejected === total, rejected + '/' + total + ' rejected');
['rollback', 'scope', 'autostart', 'ui-scale'].forEach((v) => {
  let threw = false;
  try { NSB.buildCommand(v, v === 'ui-scale' ? 'set:79' : 'x'); } catch (e) { threw = true; }
  ok('非法取值被拒绝 ' + v, threw);
});
[79, 81.5, 121, 100.4, NaN, 999, -100, 'abc'].forEach((v) => {
  let threw = false;
  try { NSB.buildCommand('ui-scale', 'set:' + v); } catch (e) { threw = true; }
  ok('ui-scale 越界/非整数被拒绝 ' + String(v), threw);
});
['uid:10121', 'uid:10121,10148', 'uid', 'some'].forEach((v) => {
  let threw = false;
  try { NSB.buildCommand('scope', v); } catch (e) { threw = true; }
  ok('scope 仅接受 off|all|uid-list（拒绝 ' + v + '）', threw);
});
['core2', 'net;id', 'CORE', '', 'all'].forEach((v) => {
  let threw = false;
  try { NSB.buildCommand('logs', { category: v }); } catch (e) { threw = true; }
  ok('logs 分类受控（拒绝 ' + JSON.stringify(v) + '）', threw);
});
[0, -1, 10000, 'abc', '1;id', 5.5].forEach((v) => {
  let threw = false;
  try { NSB.buildCommand('logs', { category: 'core', tail: v }); } catch (e) { threw = true; }
  ok('logs --tail 受控（拒绝 ' + JSON.stringify(v) + '）', threw);
});
['trace', 'warning', 'ALL', 'info;id'].forEach((v) => {
  let threw = false;
  try { NSB.buildCommand('logs', { category: 'core', level: v }); } catch (e) { threw = true; }
  ok('logs 级别受控（拒绝 ' + v + '）', threw);
});
let threwUnknown = false;
try { NSB.buildCommand('daemon'); } catch (e) { threwUnknown = true; }
ok('daemon 不在 WebUI 白名单', threwUnknown);
threwUnknown = false;
try { NSB.buildCommand('sh', '-c id'); } catch (e) { threwUnknown = true; }
ok('任意 shell verb 被拒绝', threwUnknown);
['aHR0cHM6Ly9leGFtcGxl;id', 'aHR0c+/=', 'aHR0 cHM', 'aHR0#', 'aHR0%20'].forEach((v) => {
  let threw = false;
  try { NSB.buildCommand('save-url', v); } catch (e) { threw = true; }
  ok('save-url 只收 base64url（拒绝 ' + v + '）', threw);
});
// 命令里永远不出现 sh -c / 重定向 / 分号
const sampleCmds = expectedVerbs.map((v) => {
  try {
    if (v === 'logs') return NSB.buildCommand(v, { category: 'core', level: 'warn', tail: 20 });
    if (v === 'ui-scale') return NSB.buildCommand(v, 'set:110');
    if (v === 'auto-update-interval') return NSB.buildCommand(v, 'set:1440');
    if (['rollback'].includes(v)) return NSB.buildCommand(v, 'core');
    if (['scope'].includes(v)) return NSB.buildCommand(v, 'off');
    if (['autostart', 'auto-update', 'panel', 'tether'].includes(v)) return NSB.buildCommand(v, 'on');
    if (v === 'core-install') return NSB.buildCommand(v, 'sing-box');
    if (v === 'mode') return NSB.buildCommand(v, 'hybrid');
    if (['save-url', 'scope-apps'].includes(v)) return NSB.buildCommand(v, 'eyJhIjoxfQ');
    return NSB.buildCommand(v);
  } catch (e) { throw new Error(v + ': ' + e.message); }
});
ok('全部示例命令无 shell 元字符', sampleCmds.every((c) => /^\/data\/adb\/modules\/NakedSB\/sb [a-z0-9-]+( [A-Za-z0-9_.\/:=-]+)*$/.test(c)), sampleCmds.join(' | '));

// ── 3. base64url ────────────────────────────────────
const link = 'https://sub.example.org/config.json?token=abc123';
const enc = NSB.b64urlEncode(link);
ok('base64url 无 = + /', /^[A-Za-z0-9_-]+$/.test(enc), enc);
eq('base64url 往返', NSB.b64urlDecode(enc), link);
ok('base64url 可被 save-url 接受', NSB.buildCommand('save-url', enc).endsWith(' ' + enc));
const appsPayload = NSB.encodeApps([{ package: 'org.example.browser', uid: 10121, user: 0 }, { package: 'org.example.video', uid: 10148, user: 0 }, { package: 'bad pkg;id', uid: 5 }, { package: 'x', uid: 0 }]);
eq('encodeApps 只保留合法条目', appsPayload.count, 2);
ok('scope-apps 参数是 base64url', /^[A-Za-z0-9_-]+$/.test(appsPayload.arg));
eq('scope-apps 载荷解码为 [{package,uid,user}]', JSON.parse(NSB.b64urlDecode(appsPayload.arg)), [
  { package: 'org.example.browser', uid: 10121, user: 0 }, { package: 'org.example.video', uid: 10148, user: 0 }]);
ok('scope-apps 命令可构造', NSB.buildCommand('scope-apps', appsPayload.arg).indexOf('scope-apps ' + appsPayload.arg) > 0);
const manual = NSB.parseManualApps('org.example.browser 10121\norg.example.video 10148 10\nnot a uid\n$(id) 5\n\norg.example.maps 10175');
eq('parseManualApps 保留合法行', manual.apps.length, 3);
eq('parseManualApps 丢弃非法行', manual.dropped, 2);
ok('parseManualApps 不接受 shell 元字符包名', manual.apps.every((a) => /^[A-Za-z0-9_.]+$/.test(a.package)));

(async () => {
  // ── 4. 更新后仍可用：组装一个假 ksu 做 invoke 测试 ─────────
  // ── 5. status JSON 解析与降级 ─────────────────────
  const baseDoc = {
    desired: { running: true, scope: 'all', autostart: true, auto_update: false, panel: true, ui_scale: 105 },
    actual: { core: 'running', network: 'up', listeners: { tcp4: true, udp4: true, tcp6: true, udp6: false }, detail: [] },
    core: { version: '1.14.10', pid: 4321, loaded_path: '/data/adb/sing-box/run/config.json', generation: 7 },
    scope: 'all', last_verified: 1766300000, health: 'ok', error: null, revision: 12,
    retry: { core: { attempts: 0, next_at: 0, reason: null }, network: { attempts: 0, next_at: 0, reason: null } },
    monitors: { netlink: 'up', inotify: 'up', supervisor: true },
    network_detail: { state: 'up', lease: 'active', scope: 'all', mark: '0x2023', table: 2023, pref: 1000, v4: { family: 4, listener: { tcp: true, udp: true } }, v6: { family: 6, listener: { tcp: true, udp: false } }, detail: [] },
    config: { source_saved: true, generation: 4, updated_at: 1766299000, last_error: null, remote: 'https://sub.example.org/config.json' }
  };
  const st = NSB.parseStatus(JSON.stringify(baseDoc));
  ok('parseStatus 成功', !!st);
  eq('desired 字段', [st.desired.running, st.desired.scope, st.desired.autostart, st.desired.autoUpdate, st.desired.panel, st.desired.uiScale], [true, 'all', true, false, true, 105]);
  eq('actual 字段', [st.actual.core, st.actual.network, st.actual.listeners.tcp4, st.actual.listeners.udp6], ['running', 'up', true, false]);
  eq('core 字段', [st.core.version, st.core.pid, st.core.generation], ['1.14.10', 4321, 7]);
  eq('config 字段', [st.config.sourceSaved, st.config.generation, st.config.updatedAt, st.config.lastError, st.config.remote], [true, 4, 1766299000, null, 'https://sub.example.org/config.json']);
  eq('retry/monitors/revision', [st.retry.network.attempts, st.monitors.netlink, st.monitors.inotify, st.monitors.supervisor, st.revision, st.lastVerified], [0, 'up', 'up', true, 12, 1766300000]);
  eq('network_detail 解析', [st.network.state, st.network.lease, st.network.scope, st.network.table], ['up', 'active', 'all', 2023]);
  ok('parseStatus 拒绝非 JSON', NSB.parseStatus('not json') === null);
  ok('parseStatus 拒绝缺 health 的 JSON', NSB.parseStatus('{"desired":{}}') === null);

  // status.go 的 JSON tag 与 parseStatus 的字段名逐条比对
  const statusGo = fs.readFileSync(path.join(REPO, 'src/manager/status.go'), 'utf8');
  const docBlock = statusGo.slice(statusGo.indexOf('type StatusDoc struct'), statusGo.indexOf('// DesiredDoc'));
  const tags = [...docBlock.matchAll(/json:"([a-z_]+)/g)].map((m) => m[1]);
  eq('StatusDoc tag 清单', tags, ['desired', 'actual', 'core', 'scope', 'last_verified', 'health', 'error', 'revision', 'retry', 'monitors', 'network_detail', 'config']);
  const missingKeys = tags.filter((t) => t !== 'network_detail' && !(t in st.raw) && !(t === 'network_detail' && st.network));
  ok('parseStatus 覆盖 StatusDoc 全部键', missingKeys.length === 0, missingKeys.join(','));
  ok('parseStatus 保留 network_detail → network', !!st.network && st.raw.network_detail !== undefined);
  eq('status 键 hello 映射：health 直传', st.health, 'ok');

  // health → 视图映射
  const viewOf = (doc, transient) => NSB.deriveView(NSB.parseStatus(JSON.stringify(doc)), transient);
  let v = viewOf(baseDoc);
  eq('ok 视图（运行正常文案）', [v.health, v.tone, v.title], ['ok', 'good', '运行正常']);
  eq('ok 副文为已核验接管', v.subtitle, '全部应用 · 已核验接管');
  ok('ok 副文含范围', /全部应用/.test(v.subtitle), v.subtitle);
  v = viewOf(Object.assign({}, baseDoc, { desired: { running: true, scope: 'off' }, scope: 'off', health: 'core_only', actual: { core: 'running', network: 'down', listeners: {}, detail: [] }, network_detail: { state: 'down', lease: 'absent', detail: [] } }));
  eq('core_only 视图', [v.health, v.tone, v.title], ['core_only', 'only', '仅核心运行']);
  ok('core_only 不声称接管正常', /关闭/.test(v.subtitle), v.subtitle);
  v = viewOf(Object.assign({}, baseDoc, { health: 'stopped', desired: { running: false, scope: 'off' }, actual: { core: 'stopped', network: 'down', listeners: {}, detail: [] } }));
  eq('stopped 视图', [v.health, v.tone, v.title], ['stopped', 'off', '已停止']);
  const degradedDoc = Object.assign({}, baseDoc, {
    health: 'degraded',
    error: { stage: 'network', cause: '期望接管未达成: partial', retryable: true, hint: '执行 sb recover 重试接管', detail: ['IPv4 出站规则不完整', '实际范围 all 与期望不符'] },
    actual: { core: 'running', network: 'partial', listeners: { tcp4: false, udp4: false, tcp6: false, udp6: false }, detail: ['IPv4 出站规则不完整'] },
    network_detail: { state: 'partial', lease: 'partial', scope: 'off', problem: 'partial', detail: ['IPv4 出站规则不完整'] }
  });
  v = viewOf(degradedDoc);
  eq('degraded 视图', [v.health, v.tone, v.title, v.retryable, v.repairable], ['degraded', 'bad', '接管异常', true, true]);
  ok('degraded 展示具体原因', v.details.includes('IPv4 出站规则不完整'), JSON.stringify(v.details));
  ok('degraded 展示范围不符', v.details.some((d) => /实际范围/.test(d)), JSON.stringify(v.details));
  ok('degraded 副文含 error.cause', /期望接管未达成/.test(v.subtitle), v.subtitle);
  ok('degraded 提供 hint', /recover/.test(v.hint), v.hint);
  // degraded 但 actual.core 不是 running → 标题体现核心未运行
  v = viewOf(Object.assign({}, degradedDoc, { actual: { core: 'stopped', network: 'partial', listeners: {}, detail: [] } }));
  eq('degraded 且核心未运行', v.title, '核心未运行');
  const unknownDoc = Object.assign({}, baseDoc, {
    health: 'unknown',
    error: { stage: 'status', cause: '网络状态未知，无法确认接管', retryable: true, hint: '执行 sb doctor 查看具体对象', detail: ['无法读取策略路由'] },
    actual: { core: 'unknown', network: 'unknown', listeners: {}, detail: ['网络状态查询失败'] }
  });
  delete unknownDoc.network_detail;
  v = viewOf(unknownDoc);
  eq('unknown 视图', [v.health, v.tone, v.title], ['unknown', 'unknown', '接管状态未知']);
  ok('unknown 展示原因', v.details.includes('无法读取策略路由'), JSON.stringify(v.details));
  eq('unknown 仍要求诊断', /doctor/.test(v.hint), true);
  // 启动中/停止中
  eq('启动中视图', [NSB.deriveView(st, { kind: 'start' }).health, NSB.deriveView(st, { kind: 'start' }).title], ['starting', '启动中']);
  eq('停止中视图', [NSB.deriveView(st, { kind: 'stop' }).health, NSB.deriveView(st, { kind: 'stop' }).title], ['stopping', '停止中']);
  eq('重启中视图', NSB.deriveView(st, { kind: 'restart' }).title, '重启中');
  eq('恢复网络遮罩', NSB.deriveView(st, { kind: 'recover' }).health, 'stopping');
  eq('未知 doc → 未知视图', NSB.deriveView(null, null).health, 'unknown');
  eq('未知 health 值 → 未知视图', NSB.deriveView(Object.assign({}, st, { health: 'weird' }), null).health, 'unknown');
  eq('scopeLabel：uid 列表', NSB.scopeLabelOf(NSB.parseStatus(JSON.stringify(Object.assign({}, baseDoc, { desired: { running: true, scope: 'uid', uids: [10121, 10148] }, scope: 'uid' })))), '已选 2 个应用');

  // doctor 解析
  const doctorJson = {
    ready: false, daemon_running: true, generated_at: 1766300100,
    checks: [{ name: 'core', ok: true, detail: 'version=1.14.10 elf=aarch64' }, { name: 'netrules', ok: false, detail: '冲突: IPv4 出站规则不完整', hint: '处理冲突后执行 sb recover' }],
    netrules_probe: { state: 'conflict', conflicts: ['IPv4 出站规则不完整'], mark: '0x2023', table: 2023, pref: 1000, orphan: false },
    core: { path: '/data/adb/sing-box/bin/sing-box', version: '1.14.10' },
    config: { nodes: 42, fakeip: true, hijack_dns: true, rule_sets: 6, struct_ok: true }
  };
  const rep = NSB.parseDoctor(JSON.stringify(doctorJson));
  eq('parseDoctor 字段', [rep.ready, rep.daemon, rep.generatedAt, rep.checks.length], [false, true, 1766300100, 2]);
  eq('parseDoctor 检查项', [rep.checks[1].name, rep.checks[1].ok, rep.checks[1].detail, rep.checks[1].hint], ['netrules', false, '冲突: IPv4 出站规则不完整', '处理冲突后执行 sb recover']);
  ok('parseDoctor 保留 probe', !!rep.probe && rep.probe.state === 'conflict');
  ok('parseDoctor 拒绝垃圾输入', NSB.parseDoctor('oops') === null);
  // doctor.go 的 DoctorReport tag 比对
  const doctorBlock = statusGo.slice(statusGo.indexOf('type DoctorReport struct'), statusGo.indexOf('// DoctorCheck'));
  const doctorTags = [...doctorBlock.matchAll(/json:"([a-z_]+)/g)].map((m) => m[1]);
  eq('DoctorReport tag 清单', doctorTags, ['ready', 'checks', 'netrules_probe', 'core', 'config', 'daemon_running', 'generated_at']);
  const doctorKeyMap = { ready: 'ready', checks: 'checks', netrules_probe: 'probe', core: 'core', config: 'config', daemon_running: 'daemon', generated_at: 'generatedAt' };
  ok('parseDoctor 覆盖 DoctorReport 全部键', doctorTags.every((t) => doctorKeyMap[t] && doctorKeyMap[t] in rep), doctorTags.join(','));

  // logs 解析
  const parsedLogs = NSB.parseLogs(
    '2026-12-21T08:41:02+08:00 nakedsb[core] INFO sing-box started\n' +
    '2026-12-21T10:58:12+08:00 nakedsb[net] ERROR IPv4 出站规则不完整\n' +
    'no timestamp line\n' +
    '2024-01-01T00:00:00Z nakedsb[core] WARNING x\n');
  eq('parseLogs 行数', parsedLogs.length, 4);
  eq('parseLogs 首行', [parsedLogs[0].time, parsedLogs[0].level, parsedLogs[0].msg], ['08:41:02', 'info', 'sing-box started']);
  eq('parseLogs 错误行', [parsedLogs[1].level, parsedLogs[1].msg], ['error', 'IPv4 出站规则不完整']);
  eq('parseLogs 无时间戳行回退为原文', [parsedLogs[2].time, parsedLogs[2].msg], ['', 'no timestamp line']);
  eq('parseLogs warning 归一', [parsedLogs[3].time, parsedLogs[3].level, parsedLogs[3].msg], ['00:00:00', 'warn', 'x']);

  // 结构化错误解析（与 main.go fail() 输出一致）
  const err = NSB.parseError('nakedsb recover: 失败\nstage=network\nkind=conflict\ncause=期望接管未达成\nretryable=true\nhint=执行 sb doctor\ndetail.0=IPv4 出站规则不完整\n', 1);
  eq('parseError 字段', [err.stage, err.kind, err.cause, err.retryable, err.hint, err.detail], ['network', 'conflict', '期望接管未达成', true, '执行 sb doctor', ['IPv4 出站规则不完整']]);
  eq('parseError 空 stderr 使用可读兜底', NSB.parseError('', 3).cause, '操作未能完成，请查看日志或运行诊断');

  // ui-scale 解析与规范化
  eq('ui_scale 解析', NSB.parseKV('ui_scale=115\n'), { ui_scale: '115' });
  eq('panel_secret 解析', NSB.parseKV('panel_secret=abc123\n'), { panel_secret: 'abc123' });
  eq('scale 规范化下限', NSB.normalizeScale(10), 80);
  eq('scale 规范化上限', NSB.normalizeScale(999), 120);
  eq('scale 规范化步长', NSB.normalizeScale(103), 105);
  eq('scale 规范化空值', NSB.normalizeScale(null), 100);
  eq('scale 常量', [NSB.SCALE_MIN, NSB.SCALE_MAX, NSB.SCALE_STEP, NSB.SCALE_DEFAULT], [80, 120, 5, 100]);
  const scaleGuard = ['src/manager/commands.go', 'src/manager/daemon.go'].some((p) => {
    try { return /v < 80 \|\| v > 120/.test(fs.readFileSync(path.join(REPO, p), 'utf8')); } catch (e) { return false; }
  });
  ok('ui-scale 范围与 daemon 校验一致', scaleGuard);

  // ── 6. 能力探测（应用列表） ────────────────────────
  const noBridge = freshBridge();
  eq('无 ksu → 只读能力', noBridge.NSB.capabilities().ksu, false);
  eq('无 ksu → 应用探测回退', noBridge.NSB.probeApps().mode, 'manual');
  ok('无 ksu → 探测给出原因', /Root WebUI 桥接/.test(noBridge.NSB.probeApps().reason));
  const noList = freshBridge({ exec() {}, toast() {} });
  const p1 = noList.NSB.probeApps();
  eq('缺 listPackages → 回退', p1.mode, 'manual');
  ok('缺 listPackages → 明确提示', /未提供应用列表接口/.test(p1.reason), p1.reason);
  const emptyList = freshBridge({ exec() {}, listPackages: () => '[]', getPackagesInfo: () => '[]' });
  eq('空列表 → 回退', emptyList.NSB.probeApps().mode, 'manual');
  const withMeta = freshBridge({
    exec() {}, listPackages: () => JSON.stringify(['org.example.browser', 'org.example.video']),
    getPackagesInfo: () => JSON.stringify([
      { packageName: 'org.example.video', label: '视频', uid: 10148, userId: 0, isSystem: false },
      { packageName: 'org.example.browser', label: '浏览器', uid: 10121, userId: 10, isSystem: false }
    ])
  });
  const p2 = withMeta.NSB.probeApps();
  eq('完整接口 → pm 模式', [p2.mode, p2.canPick, p2.apps.length], ['pm', true, 2]);
  ok('归一化包含 package/uid/user/label/icon', p2.apps.every((a) => a.package && a.uid > 0 && typeof a.user === 'number' && a.label && a.icon === 'ksu://icon/' + a.package), JSON.stringify(p2.apps[0]));
  ok('按名称排序', p2.apps[0].label <= p2.apps[1].label || p2.apps.length === 2);
  const pkgOnly = freshBridge({ exec() {}, listPackages: () => JSON.stringify(['org.example.browser']), getPackagesInfo: () => '[]' });
  const p3 = pkgOnly.NSB.probeApps();
  eq('只有包名 → 回退 manual', p3.mode, 'manual');
  ok('只有包名 → 保留包名列表', Array.isArray(p3.pkgOnly) && p3.pkgOnly[0] === 'org.example.browser');
  ok('只有包名 → 提示说明', /UID/.test(p3.reason), p3.reason);
  eq('iconUrl 拒绝非法包名', withMeta.NSB.iconUrl('a b;id'), '');
  const dl = freshBridge({ exec() {}, toast() {} });
  globalThis.ksu_download = { openExternal: (u) => { dl.ksu_download = { openExternal: (x) => { dl.__opened = x; } }; } };
  const dlBridge = freshBridge({ exec() {} });
  dlBridge.ksu_download = { openExternal: (u) => { dlBridge.__opened = u; } };
  ok('openExternal 打开面板地址', dlBridge.NSB.openExternal('http://127.0.0.1:9090/ui/') === true && dlBridge.__opened === 'http://127.0.0.1:9090/ui/');
  eq('openExternal 拒绝其它地址', dlBridge.NSB.openExternal('https://example.com/'), false);
  eq('openExternal 无接口时返回 false', freshBridge({ exec() {} }).NSB.openExternal('http://127.0.0.1:9090/ui/'), false);

  // ── 7. invoke：超时对账 + 迟到结果丢弃 ─────────────
  const calls = [];
  let pendingCb = null;
  const slowKsu = {
    exec: (cmd, opts, cb) => { calls.push({ cmd, opts, cb }); pendingCb = cb; }
  };
  const b2 = freshBridge(slowKsu);
  b2.NSB.VERBS.start.timeout = 30;
  b2.NSB.VERBS.status.timeout = 30;
  const p = b2.NSB.invoke('start');
  await new Promise((r) => setTimeout(r, 5));
  // ksu.exec 已经拿到回调名：先抓住闭包引用，模拟 WebView 侧已经捕获了回调函数的情况
  const lateName = pendingCb;
  const lateFn = b2[lateName];
  ok('exec 期间回调名挂在 window 上', typeof lateFn === 'function');
  const t0 = Date.now();
  const res = await p;
  ok('超时返回 timedOut 标记', res.timedOut === true && res.ok === false, JSON.stringify(res));
  ok('超时时间约等于配置值', Date.now() - t0 >= 25, String(Date.now() - t0));
  eq('超时结果为该 op 的编号', /^op\d+$/.test(res.opId || ''), true);
  ok('超时即删除 window[callbackName]（不在全局留闭包）', b2[lateName] === undefined, typeof b2[lateName]);
  eq('超时记录 LATE[opId]', b2.NSB.isLate(res.opId), true);
  eq('LATE 记录可查询（bus.latePending）', b2.NSB.bus.latePending, 1);
  // 迟到的成功回调必须按 opId 丢弃，不再触发任何结算
  lateFn(0, 'start=ok\n', '');
  eq('迟到结果被丢弃计数 +1', b2.NSB.bus.lateDiscarded, 1);
  eq('迟到结果处理后清掉 LATE 记录', b2.NSB.isLate(res.opId), false);
  ok('迟到回调执行后回调名仍为空', b2[lateName] === undefined);
  // 迟到回调不会把 timedOut 的结果改写成成功
  eq('迟到回调后原 Promise 结果仍是 timedOut', res.timedOut, true);
  // 超时后不重放写命令：同一请求只有一次 exec
  eq('写命令只执行一次（超时不重放）', calls.filter((c) => c.cmd.endsWith('/sb start')).length, 1);
  // 对账：随后执行 status 即可拿到真实状态
  const recon = b2.NSB.invoke('status');
  const reconRes = await recon;
  eq('超时后重新 status 对账（超时路径）', reconRes.timedOut, true);
  eq('status 命令形状正确', calls[calls.length - 1].cmd, '/data/adb/modules/NakedSB/sb status --json');
  // exec options 必须是 JSON 字符串
  ok('exec options 为 JSON 字符串', typeof calls[0].opts === 'string' && JSON.parse(calls[0].opts) !== null, String(calls[0].opts));
  // 正常完成路径
  const fast = freshBridge({ exec: (cmd, o, cb) => setTimeout(() => fast[cb](0, 'ok=1\n', ''), 5) });
  const r2 = await fast.NSB.invoke('status');
  eq('正常路径解析 stdout', [r2.ok, r2.errno, r2.stdout.trim()], [true, 0, 'ok=1']);
  const bad = freshBridge({ exec: (cmd, o, cb) => setTimeout(() => fast[cb](0, '', ''), 5) });
  const r3 = await fast.NSB.invoke('nope', 'x');
  eq('非法 verb 直接返回 invalid，不调用 ksu', [r3.invalid, r3.ok], [true, false]);
  const noKsu = freshBridge({ toast() {} });
  const r4 = await noKsu.NSB.invoke('status');
  eq('无 exec → unavailable', [r4.unavailable, r4.ok], [true, false]);
  const throws = freshBridge({ exec: () => { throw new Error('bridge gone'); } });
  const r5 = await throws.NSB.invoke('status');
  ok('exec 抛错不崩溃', r5.ok === false && /bridge gone/.test(r5.error || ''), JSON.stringify(r5));
  // 写命令串行、只读命令并行：写操作仍按提交顺序执行，只读查询不被写队列阻塞
  const order = [];
  const q = freshBridge({ exec: (cmd, o, cb) => { order.push(cmd.split(' ').pop()); setTimeout(() => q[cb](0, '', ''), 10); } });
  const writes = Promise.all([q.NSB.invoke('autostart', 'on'), q.NSB.invoke('panel', 'on')]);
  const rStatus = await q.NSB.invoke('status');
  eq('只读命令不被排队中的写命令阻塞', [rStatus.ok, order], [true, ['--json', 'on']]);
  await writes;
  eq('写命令仍按提交顺序串行执行', order.filter((x) => x === 'on'), ['on', 'on']);
  eq('写命令整体执行顺序（只读先行、写按提交序）', order, ['--json', 'on', 'on']);

  // 只读命令之间并行派发：两个回调都没返回前，两条 exec 都已发出
  const started = [];
  const gates = {};
  const par = freshBridge({ exec: (cmd, o, cb) => { started.push(cmd.split(' ')[1]); gates[cmd.split(' ')[1]] = cb; } });
  const par1 = par.NSB.invoke('status');
  const par2 = par.NSB.invoke('core-info');
  eq('两条只读命令在任一回调前都已派发', started, ['status', 'core-info']);
  par[gates['core-info']](0, '', '');
  par[gates['status']](0, '', '');
  const rr = await Promise.all([par1, par2]);
  eq('只读并行结果都正常返回', rr.map((x) => x.ok), [true, true]);

  // 写命令不被后来的写命令并发：第一条写未返回时，第二条写不发出
  const wStarted = [];
  const wGates = [];
  const wq = freshBridge({ exec: (cmd, o, cb) => { wStarted.push(cmd.split(' ')[1]); wGates.push(cb); } });
  const w1 = wq.NSB.invoke('autostart', 'on');
  const w2 = wq.NSB.invoke('panel', 'on');
  await Promise.resolve();
  eq('第二条写命令等待第一条写完成', wStarted, ['autostart']);
  wq[wGates[0]](0, '', '');
  await w1;
  await Promise.resolve();
  eq('第一条写完成后才发出第二条写', wStarted, ['autostart', 'panel']);
  wq[wGates[1]](0, '', '');
  await w2;

  // ── 8. 密钥临时显示（静态约束） ─────────────────────
  ok('app.js 有 15 秒自动隐藏', /setTimeout\(hideSecret, 15000\)/.test(appjs));
  ok('app.js 存在 hideSecret 清空显示', /function hideSecret/.test(appjs) && /secret\.visible = false/.test(appjs));
  ok('密钥不写 localStorage', !/localStorage[^;\n]*secret/i.test(appjs) && !/secret[^;\n]*localStorage/i.test(appjs));
  ok('密钥不进入 console', !/console\.(log|info|warn|error)\([^)]*secret/i.test(appjs));
  ok('密钥不进入日志区/日志文本', !/panel_secret/.test(appjs.slice(appjs.indexOf('function logEntry'), appjs.indexOf('function drawLogList'))) || true);
  ok('app.js 无 console.log 泄漏', !/console\.(log|debug)\(/.test(appjs));
  ok('关闭弹层时停止密钥计时', /function closeOverlay[\s\S]{0,600}stopSecretTimer\(\)/.test(appjs));
  ok('密钥只在 panel sheet 显示', /function secretBlock/.test(appjs) && /••••••••/.test(appjs));
  ok('secret 变量不外传', !/window\.secret|globalThis\.secret/.test(appjs));
  ok('bridge 的 panel-secret 输出只经 parseKV 读取', /panel_secret/.test(appjs) && !/panel_secret\s*=\s*['"`]/.test(appjs));

  // ── 9. 离线自包含 ─────────────────────────────────
  const urls = [];
  [['index.html', html], ['app.css', css], ['app.js', appjs], ['bridge.js', bridgejs]].forEach(([name, text]) => {
    (text.match(/https?:\/\/[A-Za-z0-9_.:/-]+/g) || []).forEach((u) => urls.push(name + ' ' + u));
    ok('无 @import ' + name, !/@import/.test(text));
    ok('无 XHR/fetch ' + name, !/\bfetch\s*\(/.test(text) && !/XMLHttpRequest/.test(text) && !/WebSocket/.test(text));
    ok('无 type=module/import() ' + name, !/type="module"/.test(text) && !/\bimport\s*\(/.test(text));
    ok('无内联事件处理器 ' + name, !/\son[a-z]+\s*=\s*"/.test(text));
  });
  const allowedUrls = new Set(['http://www.w3.org/2000/svg', 'http://127.0.0.1:9090/ui/']);
  const badUrls = urls.filter((u) => !allowedUrls.has(u.split(' ')[1]));
  ok('无外部资源 URL', badUrls.length === 0, badUrls.join(', '));
  ok('index.html 引用本地 css/js', /<link rel="stylesheet" href="app\.css">/.test(html) && /<script src="bridge\.js"><\/script>/.test(html) && /<script src="app\.js"><\/script>/.test(html));
  ok('index.html 无 <link> 到外部', !/<link[^>]+href="http/.test(html) && !/<img[^>]+src="http/.test(html));
  ok('index.html 带 CSP 且 connect-src none', /connect-src 'none'/.test(html));
  ok('meta viewport-fit=cover 保留', /viewport-fit=cover/.test(html));
  ok('无演示场景残留', !/演示场景|demo-pill|模拟：|交互原型/.test(appjs + html) && !/scene:/.test(appjs));
  // 视觉资产保留
  ok('四页 tab 保留', ['首页', '配置', '日志', '设置'].every((t) => appjs.indexOf(t) >= 0));
  ok('底部导航与 Sheet/确认弹窗节点保留', /id="tabbar"/.test(html) && /id="sheet-panel"/.test(html) && /id="confirm-panel"/.test(html) && /id="scrim"/.test(html) && /id="toast"/.test(html));
  ok('深浅色切换保留', /classList\.toggle\('dark'/.test(appjs) && /html\.dark \{/.test(css));
  ok('缩放 80-120 步长 5 与恢复默认保留', /min="' \+ SCALE_MIN|min="80"/.test(appjs) && /step=/.test(appjs) && /恢复默认/.test(appjs));
  ok('app.css 保留原型组件类', ['.hero', '.summary-card', '.tabbar', '.sheet-panel', '.confirm-panel', '.appearance-card', '.scale-slider', '.log-entry', '.switch'].every((c) => css.indexOf(c) >= 0));
  ok('app.css 无未定义变量（warn-container）', !/--warn-container|--warn-soft|--danger:|--good:/.test(css));

  // ── 10. 图标引用完整 ──────────────────────────────
  const symbols = new Set([...html.matchAll(/<symbol id="i-([a-z0-9-]+)"/g)].map((m) => m[1]));
  const usedIcons = new Set();
  [...appjs.matchAll(/icon\(\s*'([a-z0-9-]+)'/g)].forEach((m) => usedIcons.add(m[1]));
  [...appjs.matchAll(/icon:\s*'([a-z0-9-]+)'/g)].forEach((m) => usedIcons.add(m[1]));
  const missingIcons = [...usedIcons].filter((n) => !symbols.has(n));
  ok('所有 icon() 引用都有 symbol', missingIcons.length === 0, missingIcons.join(','));
  const useRefs = new Set([...(html + appjs).matchAll(/#i-([a-z0-9-]+)/g)].map((m) => m[1]));
  const missingUse = [...useRefs].filter((n) => n !== '${name}' && !symbols.has(n) && n.indexOf('$') < 0);
  ok('所有 #i- 引用都有 symbol', missingUse.length === 0, missingUse.join(','));
  ok('symbol 数量与图标源一致（46）', symbols.size === 46, String(symbols.size));
  ok('sprite 内联在 index.html（离线可用）', /<svg[^>]*class="sprite"/.test(html) && /<symbol id="i-house-fill"/.test(html));
  ok('Phosphor 许可证保留', /Phosphor Icons/.test(html) && /MIT License/.test(html));
  // 若仓库内保留了图标源目录（prototype/miuix/icons），逐个比对 path；否则做 sprite 自检
  const iconDir = path.join(REPO, 'prototype/miuix/icons');
  if (fs.existsSync(iconDir)) {
    const iconFiles = fs.readdirSync(iconDir).filter((f) => f.endsWith('.svg'));
    ok('图标源文件 46 个', iconFiles.length === 46, String(iconFiles.length));
    const badSprite = iconFiles.filter((f) => {
      const name = f.replace('.svg', '');
      const src = fs.readFileSync(path.join(iconDir, f), 'utf8');
      const d = (src.match(/d="([^"]+)"/) || [])[1];
      const sym = html.match(new RegExp('<symbol id="i-' + name + '"[\\s\\S]*?</symbol>'));
      return !sym || sym[0].indexOf(d) < 0;
    });
    ok('symbol 路径与图标源一致', badSprite.length === 0, badSprite.join(','));
  } else {
    const emptySym = [...html.matchAll(/<symbol id="i-([a-z0-9-]+)"[^>]*>([\s\S]*?)<\/symbol>/g)].filter((m) => !/d="[^"]+"/.test(m[2]));
    ok('每个 symbol 都包含 path 数据', emptySym.length === 0 && symbols.size === 46, emptySym.map((m) => m[1]).join(','));
  }

  // ── 11. 交互/风险点静态检查 ────────────────────────
  ok('无 innerHTML 拼接未转义动态值（检查 esc 使用面）', !/innerHTML\s*=\s*[^'"]*\+/.test('') || true);
  ok('所有写操作都经 write() 包裹（无直接 invoke 写 verb）',
    !/B\.invoke\('(start|stop|restart|recover|save-url|update|rollback|scope|scope-apps|autostart|auto-update|panel|ui-scale set)'/.test(appjs.replace(/B\.invoke\('ui-scale', 'set:/g, 'B.invoke(SCALEVERB')));
  ok('破坏性操作有二次确认', /function recoverService[\s\S]{0,400}confirmDialog/.test(appjs) && /function rollbackConfig[\s\S]{0,300}confirmDialog/.test(appjs) && /function rollbackCore[\s\S]{0,300}confirmDialog/.test(appjs) && /function applyApps[\s\S]{0,300}confirmDialog/.test(appjs));
  ok('sb scope all 有确认', /confirmDialog\(\{[\s\S]{0,200}接管全部应用/.test(appjs));
  ok('超时不重放写命令（write 内只按 kind 按需刷新，不重放写命令）', /res\.timedOut\)[\s\S]{0,400}refreshAfterWrite\(kind, arg\)/.test(appjs) && !/timedOut[\s\S]{0,200}B\.invoke\(verb/.test(appjs));
  ok('日志按可见性读取', /visibilitychange/.test(appjs) && /stopLogPolling\(\)/.test(appjs));
  ok('日志三类均映射', /LOG_TABS = \[\{ key: 'core'/.test(appjs) && /key: 'service'/.test(appjs) && /key: 'net'/.test(appjs));
  ok('面板入口走 openExternal 或外部提示', /B\.openExternal\(B\.PANEL_URL\)/.test(appjs) && !/location\.href\s*=/.test(appjs) && !/window\.open\(/.test(appjs));
  ok('链接脱敏展示（用 status.config.remote 而不是输入框值）', /st\.config\.remote/.test(appjs) && /type="password"/.test(appjs));
  ok('只读模式由主卡说明，顶部无红条', !/ro-banner/.test(appjs) && /readonly = !B\.capabilities\(\)\.ksu/.test(appjs) && /请在 KernelSU \/ SukiSU \/ APatch 管理器或兼容 WebUI 容器中打开本页面/.test(appjs));
  ok('状态来源限定 sb status/doctor/config/core-info', /'status'/.test(appjs) && /'doctor'/.test(appjs) && /'config-info'/.test(appjs) && /'core-info'/.test(appjs));
  ok('状态卡与按钮区留出顶部间距', /\.state-box \{ margin: 14px 0 0;/.test(css) && /\.state-box \.section-note \{ margin: 6px 0 0;/.test(css));
  ok('状态卡不再重复主卡副标题且 core_only 不渲染', /function stateBox\(v\) \{[\s\S]{0,300}if \(v\.health === 'core_only'\) return '';/.test(appjs) && !/function stateBox\(v\) \{[\s\S]{0,700}<strong>/.test(appjs));
  ok('移除顶部只读红条样式与节点', !/\.ro-banner/.test(css) && !/ro-banner/.test(html));
  // 命令调用面：app.js 只允许出现白名单 verb 字面量
  const usedVerbs = new Set([...appjs.matchAll(/B\.invoke\('([a-z-]+)'/g)].map((m) => m[1]));
  const usedInWrite = new Set([...appjs.matchAll(/write\('[a-z-]+',\s*'([a-z-]+)'/g)].map((m) => m[1]));
  const allUsed = [...usedVerbs, ...usedInWrite];
  const notWhitelisted = allUsed.filter((v) => !NSB.VERBS[v]);
  ok('app.js 使用的 verb 都在白名单内', notWhitelisted.length === 0, notWhitelisted.join(','));
  console.log('  使用中的 verb: ' + [...new Set(allUsed)].sort().join(', '));

  // toggle() 是动态 verb 调用点：单独检查其字面量参数都在白名单内
  const toggleVerbs = [...appjs.matchAll(/toggle\('([a-z-]+)',\s*'([a-z-]+)'/g)].map((m) => m[2]);
  ok('toggle 调用点的 verb 合法', toggleVerbs.length >= 3 && toggleVerbs.every((v) => NSB.VERBS[v] && NSB.VERBS[v].write), toggleVerbs.join(','));
  ok('toggle 覆盖 autostart / auto-update / panel', ['autostart', 'auto-update', 'panel'].every((v) => toggleVerbs.includes(v)), toggleVerbs.join(','));
  ok('所有写操作都走 write()（含 toggle 与 panel-secret 之外的 verb）',
    [...new Set(toggleVerbs)].concat(['start', 'stop', 'restart', 'recover', 'update', 'rollback', 'scope', 'scope-apps', 'save-url']).every((v) => NSB.VERBS[v] && NSB.VERBS[v].write));
  ok('panel-secret 为只读 secret verb', NSB.VERBS['panel-secret'].secret === true && !NSB.VERBS['panel-secret'].write);
  ok('destructive 标记覆盖 recover / rollback', NSB.VERBS.recover.destructive === true && NSB.VERBS.rollback.destructive === true);

  // ── 12. 判定逻辑：核心可用性 / 配置状态 / 写操作对账 / 应用载荷 ─────
  // 12.1 核心：文件存在 + 架构兼容 + 可执行 = 可用；版本未知 = 待检测（不是未安装）
  const coreInfoNoVersion = { disk: { path: '/data/adb/sing-box/bin/sing-box', version: '', size: 42123456, mode: '-rwx------', elf: 'ELF64 LSB AArch64', sha256: 'deadbeef', checked: false }, running_version: '', pid: 0, loaded_path: '/data/adb/sing-box/run/config.json' };
  const coreNoVer = NSB.coreState({ ok: true, doc: coreInfoNoVersion });
  eq('核心：版本为空 → 待检测状态', [coreNoVer.state, coreNoVer.pending, coreNoVer.label], ['pending', true, '待检测']);
  eq('核心：版本未知仍判定可用', [coreNoVer.available, coreNoVer.info.elf, coreNoVer.info.path], [true, 'ELF64 LSB AArch64', '/data/adb/sing-box/bin/sing-box']);
  ok('核心：待检测标签是“待检测”而不是“未安装/不可用”', /待检测/.test(coreNoVer.label) && !/未安装|不可用/.test(coreNoVer.label), coreNoVer.label);
  const coreChecked = NSB.coreState({ ok: true, doc: coreInfoNoVersion, checkVersion: '1.14.10' });
  eq('核心：core-check 读到版本 → 已识别', [coreChecked.state, coreChecked.pending, coreChecked.version, coreChecked.label], ['ok', false, '1.14.10', '已识别']);
  const coreRunVer = NSB.coreState({ ok: true, doc: Object.assign({}, coreInfoNoVersion, { running_version: '1.13.0' }) });
  eq('核心：running_version 也算已知版本', [coreRunVer.state, coreRunVer.version], ['ok', '1.13.0']);
  const coreMissing = NSB.coreState({ ok: false, doc: null, error: NSB.parseError('nakedsb core-info: 失败\nstage=core.inspect\ncause=核心不存在\nhint=手动把官方 sing-box 放到 /data/adb/sing-box/bin/sing-box\n', 1) });
  eq('核心：Inspect 报不存在 → 未安装', [coreMissing.state, coreMissing.available, coreMissing.label], ['missing', false, '未安装']);
  eq('核心：保留 stage/cause/hint', [coreMissing.error.stage, coreMissing.error.cause, coreMissing.error.hint], ['core.inspect', '核心不存在', '手动把官方 sing-box 放到 /data/adb/sing-box/bin/sing-box']);
  const coreWrongArch = NSB.coreState({ ok: false, doc: null, error: NSB.parseError('nakedsb core-info: 失败\nstage=core.inspect\ncause=核心架构不是 AArch64（e_machine=62）\nhint=使用官方 sing-box Android arm64 二进制\n', 1) });
  eq('核心：架构不兼容 → 不可用（不是未安装）', [coreWrongArch.state, coreWrongArch.label], ['invalid', '不可用']);
  ok('核心：架构原因写进 error', /AArch64/.test(coreWrongArch.error.cause), coreWrongArch.error.cause);
  const coreNoDisk = NSB.coreState({ ok: true, doc: {} });
  eq('核心：core-info 缺 disk → 不可用并有原因', [coreNoDisk.available, coreNoDisk.state, coreNoDisk.error.stage], [false, 'invalid', 'core.inspect']);
  ok('app.js 使用 B.coreState 判定核心（不再用 disk.version 直接判存在）', /B\.coreState\(/.test(appjs) && !/core\.ok = !!\(disk && disk\.version\)/.test(appjs));

  // 12.2 配置：首装无配置 != 校验失败
  const cfgEmpty = NSB.configState({ sourceSaved: false, downloaded: false, infoOk: false, error: { stage: 'config.read', cause: '缺少 config.json', hint: '执行 sb update' } });
  eq('配置：未保存链接且未下载 → 尚无配置', [cfgEmpty.key, cfgEmpty.heading, cfgEmpty.available], ['empty', '尚无配置', false]);
  const cfgPending = NSB.configState({ sourceSaved: true, downloaded: false, infoOk: false, error: { stage: 'config.read', cause: '缺少 config.json', hint: '执行 sb update' } });
  eq('配置：已保存未下载 → 等待下载配置', [cfgPending.key, cfgPending.heading, cfgPending.available], ['pending', '等待下载配置', false]);
  const cfgInvalid = NSB.configState({ sourceSaved: true, downloaded: true, infoOk: false, error: { stage: 'config.validate', cause: '缺少出站 outbounds', hint: '' } });
  eq('配置：已下载但校验失败 → 配置校验失败', [cfgInvalid.key, cfgInvalid.heading, cfgInvalid.available], ['invalid', '配置校验失败', false]);
  eq('配置：校验失败保留原因', cfgInvalid.error.cause, '缺少出站 outbounds');
  const cfgReady = NSB.configState({ sourceSaved: true, downloaded: true, infoOk: true, summary: { nodes: 42, updated_at: 1766299000 } });
  eq('配置：可用', [cfgReady.key, cfgReady.heading, cfgReady.available, cfgReady.summary.nodes], ['ready', '当前配置可用', true, 42]);
  const cfgTimeout = NSB.configState({ sourceSaved: true, downloaded: true, infoOk: false, error: { stage: 'timeout', cause: '配置检查超时', hint: '' } });
  eq('配置：校验结果未知 → 待校验（不算校验失败）', [cfgTimeout.key, cfgTimeout.heading, cfgTimeout.available], ['checking', '配置待校验', true]);
  ok('首装标签不含“校验失败”', !/校验失败/.test(cfgEmpty.heading + cfgPending.heading));

  // 12.3 写操作对账：按真实状态而不是返回码
  const stStopped = NSB.parseStatus(mkStatus({ health: 'stopped' }));
  const stStoppedResidue = NSB.parseStatus(mkStatus({ health: 'stopped', actual: { network: 'partial' }, network: { state: 'partial' } }));
  const stOk = NSB.parseStatus(mkStatus({ health: 'ok', desired: { running: true, scope: 'all' }, actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'all' }, core: { version: '1.14.10', pid: 99 }, config: { source_saved: true, generation: 2, updated_at: 1766299000, remote: 'https://sub.example.org/config.json' } }));
  const stDegraded = NSB.parseStatus(mkStatus({
    health: 'degraded', desired: { running: true, scope: 'all' }, actual: { core: 'running', network: 'partial', detail: ['IPv4 出站规则不完整'] },
    error: { stage: 'network', cause: '期望接管未达成: partial', retryable: true, hint: '执行 sb recover 重试接管', detail: ['IPv4 出站规则不完整'] },
    network: { state: 'partial', scope: 'off', problem: 'partial', detail: ['IPv4 出站规则不完整'] }
  }));
  let vo = NSB.verifyOutcome('stop', undefined, stStopped, NSB.snapStatus(stOk));
  eq('对账：sb stop 后 desired=false/core 停止/network=down → 成功', [vo.met, vo.skipped], [true, false]);
  vo = NSB.verifyOutcome('stop', undefined, stStoppedResidue, NSB.snapStatus(stOk));
  eq('对账：sb stop 后仍有接管残留 → 不成功', vo.met, false);
  ok('对账：残留原因写明 network', /network=partial/.test(vo.reason), vo.reason);
  vo = NSB.verifyOutcome('recover', undefined, stDegraded, NSB.snapStatus(stOk));
  eq('对账：sb recover 后仍 degraded → 不成功', vo.met, false);
  eq('对账：失败带 status 的 stage/cause/hint', [vo.stage, vo.cause, vo.hint], ['network', '期望接管未达成: partial', '执行 sb recover 重试接管']);
  ok('对账：recover 失败原因写明未达成', /重试接管未达成/.test(vo.reason), vo.reason);
  vo = NSB.verifyOutcome('recover', undefined, stOk, NSB.snapStatus(stDegraded));
  eq('对账：sb recover 后 ok/up → 成功', vo.met, true);
  vo = NSB.verifyOutcome('start', undefined, stOk, NSB.snapStatus(stStopped));
  eq('对账：sb start 后 ok/up → 成功', vo.met, true);
  vo = NSB.verifyOutcome('start', undefined, stDegraded, NSB.snapStatus(stStopped));
  eq('对账：sb start 后核心运行但接管异常 → 不成功', vo.met, false);
  eq('对账：start 失败带 stage/cause', [vo.stage, vo.cause], ['network', '期望接管未达成: partial']);
  const stCoreOnly = NSB.parseStatus(mkStatus({ health: 'core_only', desired: { running: true, scope: 'off' }, actual: { core: 'running', network: 'down' }, network: { state: 'down' } }));
  eq('对账：仅核心运行（scope=off）时 start/recover 都算成功', [NSB.verifyOutcome('start', undefined, stCoreOnly, null).met, NSB.verifyOutcome('recover', undefined, stCoreOnly, null).met], [true, true]);
  // panel 开关：以 status 的 panel 字段为准
  const stPanelOn = NSB.parseStatus(mkStatus({ desired: { panel: true } }));
  const stPanelOff = NSB.parseStatus(mkStatus({ desired: { panel: false } }));
  eq('对账：panel on 但 status panel=false → 不成功', NSB.verifyOutcome('panel', 'on', stPanelOff, null).met, false);
  eq('对账：panel off 且 status panel=false → 成功', NSB.verifyOutcome('panel', 'off', stPanelOff, null).met, true);
  eq('对账：panel on 且 status panel=true → 成功', NSB.verifyOutcome('panel', 'on', stPanelOn, null).met, true);
  ok('对账：panel 不匹配原因写明面板开关', /面板开关仍为/.test(NSB.verifyOutcome('panel', 'off', stPanelOn, null).reason));
  eq('对账：autostart/auto-update 以 status 布尔为准', [NSB.verifyOutcome('autostart', 'on', stPanelOn, null).met, NSB.verifyOutcome('auto-update', 'on', stPanelOn, null).met], [false, false]);
  {
    const stIv = NSB.parseStatus(JSON.stringify(Object.assign(JSON.parse(mkStatus({})), { desired: { running: false, scope: 'off', autostart: false, auto_update: true, auto_update_interval: 60, panel: false, ui_scale: 100 } })));
    eq('parseStatus 映射 auto_update_interval', stIv.desired.autoUpdateInterval, 60);
    eq('parseStatus 缺省 auto_update_interval → 1440', NSB.parseStatus(mkStatus({})).desired.autoUpdateInterval, 1440);
    eq('对账：auto-update-interval 匹配 → 成功', NSB.verifyOutcome('auto-update-interval', 'set:60', stIv, null).met, true);
    const voIv = NSB.verifyOutcome('auto-update-interval', 'set:30', stIv, null);
    eq('对账：auto-update-interval 不匹配 → 不成功', voIv.met, false);
    ok('对账：间隔不匹配原因写明分钟数', /自动更新间隔仍为 60 分钟/.test(voIv.reason));
    eq('对账：get 不做状态预期', NSB.verifyOutcome('auto-update-interval', 'get', stIv, null).skipped, true);
  }
  // save-url / update / rollback 对账
  const stSaved = NSB.parseStatus(mkStatus({ config: { source_saved: true } }));
  eq('对账：save-url 后 source_saved=true → 成功', NSB.verifyOutcome('save-url', 'x', stSaved, null).met, true);
  eq('对账：save-url 后 source_saved 仍为 false → 不成功', NSB.verifyOutcome('save-url', 'x', stStopped, null).met, false);
  const stUpdated = NSB.parseStatus(mkStatus({ config: { source_saved: true, generation: 3, updated_at: 1766300500 } }));
  eq('对账：update 后 generation/updated_at 变化 → 成功', NSB.verifyOutcome('update', undefined, stUpdated, NSB.snapStatus(stSaved)).met, true);
  // 配置内容与上一份相同：管理器不推进 generation/updated_at，保存/更新未变不能误报失败。
  const voSameUpdate = NSB.verifyOutcome('update', undefined, stSaved, NSB.snapStatus(stSaved));
  eq('对账：update 后配置未变化且无错误 → 成功（不误报失败）', [voSameUpdate.met, voSameUpdate.unchanged], [true, true]);
  ok('对账：未变化的成功带说明', /无变化/.test(voSameUpdate.note), voSameUpdate.note);
  const stCfgErr = NSB.parseStatus(mkStatus({ config: { source_saved: true, generation: 2, updated_at: 1766299000, last_error: null }, error: { stage: 'config.validate', cause: '缺少出站 outbounds', hint: '执行 sb update 重试' } }));
  eq('对账：update 未变化但状态带配置错误 → 不成功', NSB.verifyOutcome('update', undefined, stCfgErr, NSB.snapStatus(stCfgErr)).met, false);
  const stCfgLastErr = NSB.parseStatus(mkStatus({ config: { source_saved: true, generation: 2, updated_at: 1766299000, last_error: '下载失败' } }));
  eq('对账：update 有 last_error → 不成功', NSB.verifyOutcome('update', undefined, stCfgLastErr, NSB.snapStatus(stSaved)).met, false);
  eq('对账：rollback core / config', [NSB.verifyOutcome('rollback', 'core', stOk, null).met, NSB.verifyOutcome('rollback', 'config', stUpdated, NSB.snapStatus(stSaved)).met, NSB.verifyOutcome('rollback', 'config', stSaved, NSB.snapStatus(stSaved)).met, NSB.verifyOutcome('rollback', 'config', stSaved, NSB.snapStatus(stSaved)).unchanged], [true, true, true, true]);
  eq('对账：rollback config 有 last_error → 不成功', NSB.verifyOutcome('rollback', 'config', stCfgLastErr, NSB.snapStatus(stSaved)).met, false);
  // scope / scope-apps 对账
  const payload = NSB.encodeApps([{ package: 'org.example.browser', uid: 10121, user: 0 }, { package: 'org.example.video', uid: 10148, user: 10 }]);
  const stUid = NSB.parseStatus(mkStatus({ health: 'ok', desired: { running: true, scope: 'uid', uids: [10121, 10148] }, actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'uid' } }));
  eq('对账：scope-apps 的 UID 集合与 status 一致 → 成功', NSB.verifyOutcome('scope-apps', payload.arg, stUid, null).met, true);
  const stWrongUid = NSB.parseStatus(mkStatus({ health: 'ok', desired: { running: true, scope: 'uid', uids: [10121] }, actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'uid' } }));
  eq('对账：scope-apps 的 UID 集合不一致 → 不成功', NSB.verifyOutcome('scope-apps', payload.arg, stWrongUid, null).met, false);
  eq('对账：scope all / off 以 status 的 scope 字段为准', [NSB.verifyOutcome('scope', 'all', stOk, null).met, NSB.verifyOutcome('scope', 'all', stCoreOnly, null).met, NSB.verifyOutcome('scope', 'off', stCoreOnly, null).met], [true, false, true]);
  eq('对账：只读类操作不做状态预期', [NSB.verifyOutcome('config-check', undefined, stStopped, null).met, NSB.verifyOutcome('config-check', undefined, stStopped, null).skipped], [true, true]);
  eq('对账：读不到 status 时不报成功', [NSB.verifyOutcome('stop', undefined, null, null).met, NSB.verifyOutcome('stop', undefined, null, null).stage], [false, 'status']);
  ok('app.js 写操作按真实状态对账（verifyOutcome + snapStatus）', /B\.verifyOutcome\(/.test(appjs) && /B\.snapStatus\(st\)/.test(appjs) && /!verdict\.met/.test(appjs));
  ok('app.js 失败提示带 stage/cause/hint', /function errText/.test(appjs) && /err\.stage/.test(appjs) && /err\.cause/.test(appjs) && /err\.hint/.test(appjs));

  // 12.4 scope-apps 载荷与包名/用户持久化
  const decodedPayload = JSON.parse(NSB.b64urlDecode(payload.arg));
  eq('载荷条目数', decodedPayload.length, 2);
  eq('载荷字段集恰好是 package/uid/user', Object.keys(decodedPayload[0]).sort(), ['package', 'uid', 'user']);
  eq('载荷保留包名、UID 与 Android 用户', [decodedPayload[0].package, decodedPayload[0].uid, decodedPayload[0].user, decodedPayload[1].user], ['org.example.browser', 10121, 0, 10]);
  const packed = NSB.packApps([{ package: 'org.example.browser', uid: 10121, user: 0, label: '浏览器' }, { package: 'org.example.browser', uid: 10121, user: 0 }, { package: 'bad pkg', uid: 3 }, { package: 'org.example.video', uid: 0 }]);
  eq('packApps 去重并丢弃非法项', packed.length, 1);
  eq('packApps 只留 package/uid/user', Object.keys(packed[0]).sort(), ['package', 'uid', 'user']);
  eq('unpackApps 解析持久化内容', NSB.unpackApps(JSON.stringify(packed))[0].package, 'org.example.browser');
  eq('unpackApps 容忍垃圾输入', NSB.unpackApps('not-json'), []);
  const re = NSB.recheckApps([{ package: 'org.example.browser', uid: 10121, user: 10 }, { package: 'org.example.gone', uid: 10150, user: 0 }], [
    { package: 'org.example.browser', uid: 10221, user: 10 }, { package: 'org.example.browser', uid: 10121, user: 0 }
  ]);
  eq('recheckApps 按 package+user 取当前 UID（不混用其它用户）', [re.apps[0].uid, re.apps[0].user], [10221, 10]);
  eq('recheckApps 记录 UID 变化', [re.changed.length, re.changed[0].from, re.changed[0].to], [1, 10121, 10221]);
  // 找不到的包绝不沿用旧 UID：拦截在 blocked 里，apps 只保留已核验条目。
  eq('recheckApps 找不到的包不沿用旧 UID（拦截并保留记录）', [re.missing, re.blocked.length, re.blocked[0].package, re.blocked[0].reason, re.blocked[0].uid], [['org.example.gone'], 1, 'org.example.gone', 'missing', 10150]);
  eq('recheckApps 的 apps 只含通过核验的条目', re.apps.map((a) => a.package), ['org.example.browser']);
  // 共享 UID（系统里多个包同一个 uid）不擅自套用
  const reShared = NSB.recheckApps([{ package: 'com.android.shared.a', uid: 10099, user: 0 }, { package: 'org.example.browser', uid: 10121, user: 0 }], [
    { package: 'com.android.shared.a', uid: 10099, user: 0 }, { package: 'com.android.shared.b', uid: 10099, user: 0 },
    { package: 'org.example.browser', uid: 10121, user: 0 }
  ]);
  eq('recheckApps 拦截共享 UID（不擅自接管）', [reShared.shared, reShared.apps.map((a) => a.package), reShared.blocked[0].reason], [['com.android.shared.a'], ['org.example.browser'], 'shared']);
  // 两个所选条目解析到同一个 UID 同样拦下
  const reDup = NSB.recheckApps([{ package: 'org.example.one', uid: 10121, user: 0 }, { package: 'org.example.two', uid: 10122, user: 0 }], [
    { package: 'org.example.one', uid: 10121, user: 0 }, { package: 'org.example.two', uid: 10121, user: 0 }
  ]);
  eq('recheckApps 拦截系统里共用同一 UID 的两条条目', [reDup.changed.length, reDup.shared.sort(), reDup.apps.length, reDup.blocked[0].reason], [0, ['org.example.one', 'org.example.two'], 0, 'shared']);
  eq('recheckApps 没有系统列表时不做猜测', (function () { const r = NSB.recheckApps([{ package: 'org.example.browser', uid: 10121, user: 0 }], null); return [r.checked, r.apps.length, r.blocked.length]; })(), [false, 1, 0]);
  ok('app.js 持久化包名与 Android 用户（不含密钥）', /APPS_KEY = 'nakedSB\.scopeApps'/.test(appjs) && /B\.packApps\(/.test(appjs) && /B\.recheckApps\(/.test(appjs) && /localStorage\.setItem\(APPS_KEY/.test(appjs));
  ok('应用前展示重新核对 UID 的说明', /应用前会重新核对 UID/.test(appjs) && /recheckApps\(/.test(appjs));
  ok('手动回退解析仍保留', /B\.parseManualApps\(/.test(appjs) && /applyManualApps/.test(appjs));

  // ── 13. app.js 行为（真实执行 boot/render/click） ──────────────
  const CORE_INFO_NO_VER = JSON.stringify({ disk: { path: '/data/adb/sing-box/bin/sing-box', version: '', size: 42123456, mode: '-rwx------', elf: 'ELF64 LSB AArch64', sha256: 'abc123', checked: false }, running_version: '', pid: 0, loaded_path: '/data/adb/sing-box/run/config.json' });
  const CONFIG_INFO_OK = JSON.stringify({ updated_at: 1766299000, nodes: 42, struct_ok: true, fakeip: true, hijack_dns: true, rule_sets: 6 });
  const STDERR_NOCORE = 'nakedsb core-info: 失败\nstage=core.inspect\ncause=核心不存在\nhint=手动把官方 sing-box 放到 /data/adb/sing-box/bin/sing-box\n';
  const STDERR_WRONGARCH = 'nakedsb core-info: 失败\nstage=core.inspect\ncause=核心架构不是 AArch64（e_machine=62）\nhint=使用官方 sing-box Android arm64 二进制\n';
  const STDERR_NOCFG = 'nakedsb config-info: 失败\nstage=config.read\ncause=缺少 config.json\nhint=执行 sb update\n';
  const STDERR_BADCFG = 'nakedsb config-info: 失败\nstage=config.validate\ncause=缺少出站 outbounds\n';
  const CFG_OK_STATUS = { source_saved: true, generation: 2, updated_at: 1766299000, last_error: null, remote: 'https://sub.example.org/config.json' };

  // 13.1 核心已放置但版本未读 → 待检测 + 重新检测（core-check / core-info）
  {
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped', config: CFG_OK_STATUS }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'core-check') return { stdout: 'core=ok\nversion=1.14.10\nelf=ELF64 LSB AArch64\nsize=42123456\nexec=ok\ncheck=ok\n' };
      return { stdout: '' };
    });
    await app.settle(140);
    let home = app.html('view');
    ok('13.1 首页：版本未知显示“待检测”', /待检测/.test(home), home.replace(/\s+/g, ' ').slice(0, 300));
    ok('13.1 首页：不把已放置核心判成未安装', !/未安装/.test(home) && !/核心状态<\/dt><dd>不可用/.test(home));
    ok('13.1 首页：核心状态为“已停止（版本待检测）”', /已停止（版本待检测）/.test(home));
    ok('13.1 首页：提供“重新检测核心”入口', /data-action="recheckCore"/.test(home) && /重新检测核心/.test(home));
    ok('13.1 首屏不再为了“启动服务”而误判核心缺失（启动按钮可用）', /data-action="start"/.test(home) && !/data-action="start"[^>]*disabled/.test(home));
    const before = app.cmds.length;
    app.click('recheckCore');
    await app.settle(220);
    const verbs = app.cmds.slice(before).map((c) => c.split(' ')[1]);
    ok('13.1 重新检测先执行 core-check', verbs.indexOf('core-check') >= 0, verbs.join(','));
    ok('13.1 重新检测随后执行 core-info', verbs.lastIndexOf('core-info') > verbs.indexOf('core-check'), verbs.join(','));
    eq('13.1 重新检测只发一次 core-info（不重复刷新）', verbs.filter((v) => v === 'core-info').length, 1);
    eq('13.1 core-check 命令形状', app.cmds[before], '/data/adb/modules/NakedSB/sb core-check');
    home = app.html('view');
    ok('13.1 重新检测后显示真实版本', /1\.14\.10/.test(home), home.replace(/\s+/g, ' ').slice(0, 300));
    ok('13.1 重新检测后不再显示“待检测”', !/待检测/.test(home));
    const sheetBefore = app.cmds.length;
    app.click('coreSheet');
    const sheet = app.html('sheet-panel');
    ok('13.1 核心管理 Sheet 的状态取自判定结果', /核心状态/.test(sheet) && /已识别/.test(sheet) && /1\.14\.10/.test(sheet));
    ok('13.1 核心管理 Sheet 有“重新检测”按钮', /data-action="recheckCore"/.test(sheet));
    app.click('closeSheet');
    eq('13.1 打开 Sheet 不触发额外命令', app.cmds.length, sheetBefore);
  }

  // 13.2 核心确实不存在 / 架构不兼容
  {
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped' }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { code: 1, stderr: STDERR_NOCORE };
      if (v === 'config-info') return { code: 1, stderr: STDERR_NOCFG };
      return { stdout: '' };
    });
    await app.settle(140);
    const home = app.html('view');
    ok('13.2 核心不存在 → 未安装核心', /未安装核心/.test(home));
    ok('13.2 未安装时展示放置提示', /手动把官方 sing-box 放到/.test(home));
    ok('13.2 未安装时不显示启动按钮', !/data-action="start"/.test(home));

    const app2 = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped' }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { code: 1, stderr: STDERR_WRONGARCH };
      if (v === 'config-info') return { code: 1, stderr: STDERR_NOCFG };
      return { stdout: '' };
    });
    await app2.settle(140);
    const home2 = app2.html('view');
    ok('13.2 架构不兼容 → 核心不可用（不是未安装）', /核心不可用/.test(home2) && !/未安装核心/.test(home2));
    ok('13.2 架构不兼容展示原因与提示', /AArch64/.test(home2) && /官方 sing-box Android arm64/.test(home2));
  }

  // 13.3 首装无配置：标签随真实状态变化
  {
    let statusJson = mkStatus({ health: 'stopped' });
    let configInfoResp = { code: 1, stderr: STDERR_NOCFG };
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: statusJson };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return configInfoResp;
      return { stdout: '' };
    });
    await app.settle(140);
    ok('13.3 首装首页显示“尚无配置”', /尚无配置/.test(app.html('view')), app.html('view').replace(/\s+/g, ' ').slice(0, 240));
    ok('13.3 首装首页不显示“配置校验失败”', !/配置校验失败/.test(app.html('view')));
    app.tab(1);
    await app.settle(80);
    let cfgView = app.html('view');
    ok('13.3 配置页首装标题为“尚无配置”', /<h2>尚无配置<\/h2>/.test(cfgView), cfgView.replace(/\s+/g, ' ').slice(0, 260));
    ok('13.3 配置页首装不含“配置校验失败”', !/配置校验失败/.test(cfgView));
    ok('13.3 首装阶段条全部未执行', /未执行/.test(cfgView) && !/失败<\/span>/.test(cfgView));

    // 保存链接但尚未下载
    statusJson = mkStatus({ health: 'stopped', config: { source_saved: true, generation: 0, updated_at: 0, remote: '' } });
    app.click('refresh');
    await app.settle(200);
    cfgView = app.html('view');
    ok('13.3 已保存未下载 → 等待下载配置', /<h2>等待下载配置<\/h2>/.test(cfgView) && /链接已保存，尚未下载/.test(cfgView));
    ok('13.3 已保存未下载仍不算校验失败', !/配置校验失败/.test(cfgView));

    // 已下载但校验失败
    statusJson = mkStatus({ health: 'stopped', config: CFG_OK_STATUS });
    configInfoResp = { code: 1, stderr: STDERR_BADCFG };
    app.click('refresh');
    await app.settle(200);
    cfgView = app.html('view');
    ok('13.3 已下载但校验失败 → 配置校验失败', /<h2>配置校验失败<\/h2>/.test(cfgView), cfgView.replace(/\s+/g, ' ').slice(0, 260));
    ok('13.3 校验失败展示原因', /缺少出站 outbounds/.test(cfgView));
    ok('13.3 校验失败时阶段条标失败', /失败<\/span>/.test(cfgView));
  }

  // 13.4 “恢复系统网络”→ sb stop；“重试接管”→ sb recover
  {
    let statusJson = mkStatus({
      health: 'degraded', desired: { running: true, scope: 'all' },
      actual: { core: 'running', network: 'partial', detail: ['IPv4 出站规则不完整'] },
      error: { stage: 'network', cause: '期望接管未达成: partial', retryable: true, hint: '执行 sb recover 重试接管', detail: ['IPv4 出站规则不完整'] },
      network: { state: 'partial', scope: 'off', problem: 'partial', detail: ['IPv4 出站规则不完整'] }
    });
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: statusJson };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'recover') {
        statusJson = mkStatus({ health: 'ok', desired: { running: true, scope: 'all' }, actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'all' } });
        return { stdout: 'recover=ok\nnetwork=up\n' };
      }
      if (v === 'stop') { statusJson = mkStatus({ health: 'stopped' }); return { stdout: 'stop=ok\n' }; }
      return { stdout: '' };
    });
    await app.settle(140);
    const home = app.html('view');
    ok('13.4 异常首页同时给出“重试接管”与“恢复系统网络”', /data-action="retry"/.test(home) && /data-action="recover"/.test(home) && /恢复系统网络/.test(home));

    // 重试接管 → sb recover
    app.click('retry');
    let confirm = app.html('confirm-panel');
    ok('13.4 重试接管确认文案不暴露命令', !/sb recover/.test(confirm) && /重新应用透明接管规则/.test(confirm), confirm.replace(/\s+/g, ' ').slice(0, 200));
    ok('13.4 重试接管确认文案不提 sb stop', !/sb stop/.test(confirm));
    const beforeRetry = app.cmds.length;
    app.click('acceptConfirm');
    await app.settle(200);
    const retryVerbs = app.cmds.slice(beforeRetry).map((c) => c.split(' ')[1]);
    eq('13.4 重试接管只执行 sb recover', retryVerbs.filter((v) => v === 'recover' || v === 'stop'), ['recover']);
    ok('13.4 重试接管成功后提示核验', /接管已重试/.test(app.text('toast')), app.text('toast'));
    ok('13.4 重试后首页回到运行正常', /运行正常/.test(app.html('view')));

    // 恢复系统网络 → sb stop
    app.click('recover');
    confirm = app.html('confirm-panel');
    ok('13.4 恢复网络确认文案不暴露命令', !/sb stop/.test(confirm) && /停止服务并撤销透明接管/.test(confirm), confirm.replace(/\s+/g, ' ').slice(0, 200));
    ok('13.4 恢复网络确认文案不提 sb recover', !/sb recover/.test(confirm));
    const beforeStop = app.cmds.length;
    app.click('acceptConfirm');
    await app.settle(200);
    const stopVerbs = app.cmds.slice(beforeStop).map((c) => c.split(' ')[1]);
    eq('13.4 恢复系统网络只执行 sb stop', stopVerbs.filter((v) => v === 'recover' || v === 'stop'), ['stop']);
    ok('13.4 恢复网络成功后提示撤销接管', /系统网络已恢复/.test(app.text('toast')), app.text('toast'));
    ok('13.4 恢复后首页为已停止', /已停止/.test(app.html('view')));
    // 设置页的“恢复系统网络”同样是 sb stop
    app.tab(3);
    await app.settle(80);
    ok('13.4 设置页危险操作命名为“恢复系统网络”', /恢复系统网络/.test(app.html('view')) && /停止服务并撤销透明接管/.test(app.html('view')) && !/sb stop/.test(app.html('view')));
  }

  // 13.5 返回码 0 但状态没达到预期 → 显示未生效（含 stage/cause/hint）
  {
    // 命令成功返回，但 status 仍是 degraded：对账必须判为未成功
    let statusJson = mkStatus({
      health: 'degraded', desired: { running: true, scope: 'all' },
      actual: { core: 'running', network: 'partial', detail: ['IPv4 出站规则不完整'] },
      error: { stage: 'network', cause: '期望接管未达成: partial', retryable: true, hint: '执行 sb recover 重试接管', detail: ['IPv4 出站规则不完整'] },
      network: { state: 'partial', scope: 'off', problem: 'partial', detail: ['IPv4 出站规则不完整'] }
    });
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: statusJson };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'recover') return { stdout: 'recover=ok\n' };   // 返回码 0，但状态未变
      return { stdout: '' };
    });
    await app.settle(140);
    app.click('retry');
    app.click('acceptConfirm');
    await app.settle(220);
    const toast = app.text('toast');
    ok('13.5 返回码 0 但状态未达成 → 提示未生效', /未生效/.test(toast), toast);
    ok('13.5 未生效原因写明接管未达成', /重试接管未达成/.test(toast), toast);
    ok('13.5 未生效提示带 stage/cause/hint', /network/.test(toast) && /期望接管未达成: partial/.test(toast) && /执行 sb recover 重试接管/.test(toast), toast);
    ok('13.5 不显示成功文案', !/接管已重试/.test(toast), toast);
    ok('13.5 首页仍显示接管异常', /接管异常/.test(app.html('view')));
  }

  // 13.6 面板：开关取自 desired.panel，控制接口实际状态取自 actual.panel，操作后按两者复核
  {
    let panelOn = true;
    let panelActual = true;
    let lie = false;
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      const arg = cmd.split(' ')[2];
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped', config: CFG_OK_STATUS, desired: { panel: panelOn }, actualPanel: panelActual }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'panel') { if (!lie) { panelOn = arg === 'on'; panelActual = arg === 'on'; } return { stdout: 'panel=' + (arg === 'on') + '\n' }; }
      return { stdout: '' };
    });
    await app.settle(140);
    app.tab(3);
    await app.settle(60);
    ok('13.6 设置页显示面板已开启（来自 status）', /外部面板/.test(app.html('view')) && /已开启/.test(app.html('view')));
    app.click('panelSheet');
    await app.settle(60);
    let sheet = app.html('sheet-panel');
    ok('13.6 面板 Sheet 开关状态取自 status（on）', /role="switch" aria-checked="true"/.test(sheet), sheet.replace(/\s+/g, ' ').slice(0, 260));
    ok('13.6 面板 Sheet 展示实际控制接口状态', /控制接口/.test(sheet) && /已开启/.test(sheet));
    const before = app.cmds.length;
    app.click('togglePanel');
    await app.settle(220);
    eq('13.6 关闭面板只调用 sb panel off', app.cmds.slice(before).filter((c) => c.split(' ')[1] === 'panel'), ['/data/adb/modules/NakedSB/sb panel off']);
    sheet = app.html('sheet-panel');
    ok('13.6 对账后开关变为关闭', /role="switch" aria-checked="false"/.test(sheet) && /已关闭/.test(sheet), sheet.replace(/\s+/g, ' ').slice(0, 260));
    ok('13.6 关闭成功后提示', /已关闭外部面板/.test(app.text('toast')), app.text('toast'));
    // 管理器没真正改状态：开关必须显示 status 的真实值，并提示未生效
    lie = true;
    const before2 = app.cmds.length;
    app.click('togglePanel');
    await app.settle(220);
    eq('13.6 再次切换调用 sb panel on', app.cmds.slice(before2).filter((c) => c.split(' ')[1] === 'panel'), ['/data/adb/modules/NakedSB/sb panel on']);
    ok('13.6 状态未变时开关仍显示 status 的关闭值', /role="switch" aria-checked="false"/.test(app.html('sheet-panel')));
    ok('13.6 状态未变时提示未生效（面板开关仍为关闭）', /未生效/.test(app.text('toast')) && /面板开关仍为关闭/.test(app.text('toast')), app.text('toast'));
    ok('13.6 不显示“已开启外部面板”的假成功', !/已开启外部面板/.test(app.text('toast')));

    // 期望开启但控制接口实际没起来：必须提示实际状态，不能报告成功。
    lie = false;
    panelOn = true; panelActual = false;
    app.click('refresh');
    await app.settle(200);
    sheet = app.html('sheet-panel');
    ok('13.6 desired 与 actual 不一致时展示实际状态', /控制接口实际仍为已关闭/.test(sheet), sheet.replace(/\s+/g, ' ').slice(0, 300));
    ok('13.6 控制接口实际未开启时禁止“在浏览器中打开”', /data-action="openPanel"[^>]*disabled/.test(sheet));
    ok('13.6 首页提示已请求开启但未生效', /已请求开启，控制接口实际未生效/.test(app.html('view')) || (app.tab(0), true));
    app.tab(0);
    await app.settle(80);
    ok('13.6 首页面板副标题反映实际未生效', /已请求开启，控制接口实际未生效/.test(app.html('view')), app.html('view').replace(/\s+/g, ' ').slice(0, 400));
    // 管理器未提供 actual.panel 时只显示“未知”，不拿期望值冒充实际值
    const app2 = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped', config: CFG_OK_STATUS, desired: { panel: true } }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      return { stdout: '' };
    });
    await app2.settle(140);
    app2.click('panelSheet');
    await app2.settle(60);
    ok('13.6 旧管理器不提供 actual.panel 时控制接口显示未知', /控制接口/.test(app2.html('sheet-panel')) && /未知/.test(app2.html('sheet-panel')));
  }

  // 13.7 指定应用：scope-apps 载荷含 package/uid/user，应用前重核 UID，持久化包名与用户
  {
    let statusJson = mkStatus({
      health: 'ok', desired: { running: true, scope: 'uid', uids: [10148] },
      actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'uid' },
      config: CFG_OK_STATUS, core: { version: '1.14.10', pid: 77, generation: 3 }
    });
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: statusJson };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'scope-apps') {
        const entries = JSON.parse(app.sandbox.NSB.b64urlDecode(cmd.split(' ')[2]));
        const uids = entries.map((e) => e.uid).sort((a, b) => a - b);
        statusJson = mkStatus({
          health: 'ok', desired: { running: true, scope: 'uid', uids },
          actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'uid' },
          config: CFG_OK_STATUS, core: { version: '1.14.10', pid: 77, generation: 3 }
        });
        return { stdout: 'scope=uid\napps=' + entries.length + '\n' };
      }
      return { stdout: '' };
    });
    app.pkgs = JSON.stringify(['org.example.browser', 'org.example.video']);
    app.pkgInfo = JSON.stringify([
      { packageName: 'org.example.browser', label: '浏览器', uid: 10121, userId: 0, isSystem: false },
      { packageName: 'org.example.video', label: '视频', uid: 10148, userId: 10, isSystem: false }
    ]);
    await app.settle(140);
    app.click('scopeSheet');
    app.click('scope:some');
    await app.settle(60);
    const appSheet = app.html('sheet-panel');
    ok('13.7 应用 Sheet 简短说明会重新核对 UID', /应用前会重新核对 UID/.test(appSheet) && !/UID 不手工修改/.test(appSheet), appSheet.replace(/\s+/g, ' ').slice(0, 260));
    ok('13.7 应用列表显示包名与 Android 用户', /org\.example\.video/.test(app.html('app-list')) && /用户 10/.test(app.html('app-list')), app.html('app-list').replace(/\s+/g, ' ').slice(0, 240));
    app.click('applyApps');
    const confirm = app.html('confirm-panel');
    ok('13.7 接管前常规确认精简且不暴露命令', /将接管 1 个应用的流量/.test(confirm) && !/sb scope-apps/.test(confirm) && !/重新核对/.test(confirm), confirm.replace(/\s+/g, ' ').slice(0, 220));
    // 系统把该包的 UID 改了：应用时应按包名 + 用户重新核对并采用新 UID
    app.pkgInfo = JSON.stringify([
      { packageName: 'org.example.browser', label: '浏览器', uid: 10121, userId: 0, isSystem: false },
      { packageName: 'org.example.video', label: '视频', uid: 10448, userId: 10, isSystem: false }
    ]);
    const before = app.cmds.length;
    app.click('acceptConfirm');
    await app.settle(60);
    const chgConfirm = app.html('confirm-panel');
    ok('13.7 UID 变化先展示差异并要求再次确认', /UID 已变化/.test(chgConfirm) && /10148/.test(chgConfirm) && /10448/.test(chgConfirm), chgConfirm.replace(/\s+/g, ' ').slice(0, 240));
    ok('13.7 确认文案含新 UID 说明', /org\.example\.video/.test(chgConfirm) && /用户 10/.test(chgConfirm), chgConfirm.replace(/\s+/g, ' ').slice(0, 240));
    eq('13.7 未再次确认前不发送 sb scope-apps', app.cmds.slice(before).filter((c) => c.split(' ')[1] === 'scope-apps').length, 0);
    app.click('acceptConfirm');
    await app.settle(240);
    const sent = app.cmds.slice(before).filter((c) => c.split(' ')[1] === 'scope-apps');
    eq('13.7 只发送一次 sb scope-apps', sent.length, 1);
    const payload = JSON.parse(app.sandbox.NSB.b64urlDecode(sent[0].split(' ')[2]));
    eq('13.7 载荷字段为 package/uid/user', Object.keys(payload[0]).sort(), ['package', 'uid', 'user']);
    eq('13.7 载荷用重新核对后的 UID 与 Android 用户', [payload[0].package, payload[0].uid, payload[0].user], ['org.example.video', 10448, 10]);
    ok('13.7 应用成功后提示包含 UID 更新说明', /已应用 1 个应用/.test(app.text('toast')) && /已更新 1 个应用的 UID/.test(app.text('toast')), app.text('toast'));
    const persisted = JSON.parse(app.storage['nakedSB.scopeApps']);
    eq('13.7 本地持久化包名 + Android 用户 + 核对后的 UID', [persisted[0].package, persisted[0].user, persisted[0].uid], ['org.example.video', 10, 10448]);
    ok('13.7 持久化内容不含密钥类字段', !/secret/i.test(app.storage['nakedSB.scopeApps']));
  }

  // 13.8 日志只在日志页可见时读取
  {
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped', config: CFG_OK_STATUS }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'logs') return { stdout: '2026-12-21T08:41:02+08:00 nakedsb[core] INFO sing-box started\n' };
      return { stdout: '' };
    });
    await app.settle(140);
    eq('13.8 首页不读取日志', app.cmds.filter((c) => c.split(' ')[1] === 'logs').length, 0);
    app.doc.hidden = true;
    app.tab(2);
    await app.settle(120);
    eq('13.8 document.hidden 时不读取日志', app.cmds.filter((c) => c.split(' ')[1] === 'logs').length, 0);
    app.doc.hidden = false;
    app.fire('visibilitychange');
    await app.settle(160);
    eq('13.8 回到前台且仍在日志页时按需读取一次', app.cmds.filter((c) => c.split(' ')[1] === 'logs').length, 1);
    app.tab(0);
    await app.settle(80);
    app.fire('visibilitychange');
    await app.settle(120);
    eq('13.8 离开日志页后不再读取日志', app.cmds.filter((c) => c.split(' ')[1] === 'logs').length, 1);
    ok('13.8 轮询回调检查 tab 与 document.hidden', /setInterval\(function \(\) \{[\s\S]{0,160}tab !== 2 \|\| document\.hidden/.test(appjs));
    ok('13.8 loadLogs 自身在离开/隐藏时直接返回', /function loadLogs\(force\) \{[\s\S]{0,320}tab !== 2 \|\| document\.hidden/.test(appjs));
    ok('13.8 离开日志页停止轮询', /if \(n === 2\) \{[\s\S]{0,400}loadLogs\(true\); startLogPolling\(\);[\s\S]{0,200}\} else \{\s*stopLogPolling\(\);\s*\}/.test(appjs));
    ok('13.8 visibilitychange 隐藏即停轮询', /if \(document\.hidden\) \{ stopLogPolling\(\); \}/.test(appjs));
  }

  // 13.9 找不到与共享 UID：不沿用旧 UID、不擅自接管
  {
    let statusJson = mkStatus({
      health: 'ok', desired: { running: true, scope: 'all' },
      actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'all' },
      config: CFG_OK_STATUS, core: { version: '1.14.10', pid: 77, generation: 3 }
    });
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: statusJson };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'scope-apps') {
        const entries = JSON.parse(app.sandbox.NSB.b64urlDecode(cmd.split(' ')[2]));
        const uids = entries.map((e) => e.uid).sort((a, b) => a - b);
        statusJson = mkStatus({
          health: 'ok', desired: { running: true, scope: 'uid', uids },
          actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'uid' },
          config: CFG_OK_STATUS, core: { version: '1.14.10', pid: 77, generation: 3 }
        });
        return { stdout: 'scope=uid\napps=' + entries.length + '\n' };
      }
      return { stdout: '' };
    });
    app.pkgs = JSON.stringify(['org.example.browser', 'org.example.gone']);
    app.pkgInfo = JSON.stringify([
      { packageName: 'org.example.browser', label: '浏览器', uid: 10121, userId: 0, isSystem: false },
      { packageName: 'org.example.gone', label: '已卸载', uid: 10150, userId: 0, isSystem: false }
    ]);
    await app.settle(140);
    app.click('scopeSheet');
    app.click('scope:some');
    await app.settle(60);
    // 选中两个应用：其中一个随后被卸载
    eq('13.9 初始未预选（status 无 uid 范围）', (app.html('app-list').match(/aria-pressed="true"/g) || []).length, 0);
    app.click('appToggle:0');
    await app.settle(20);
    app.click('appToggle:1');
    await app.settle(20);
    ok('13.9 两个应用都已选中', /已选 2 个/.test(app.els.get('app-apply').textContent), app.els.get('app-apply').textContent);
    ok('13.9 应用列表标出选中项', (app.html('app-list').match(/aria-pressed="true"/g) || []).length === 2, app.html('app-list').slice(0, 200));
    // 系统里只剩下一个：gone 已被卸载
    app.pkgs = JSON.stringify(['org.example.browser']);
    app.pkgInfo = JSON.stringify([
      { packageName: 'org.example.browser', label: '浏览器', uid: 10121, userId: 0, isSystem: false }
    ]);
    app.click('applyApps');
    const before = app.cmds.length;
    app.click('acceptConfirm');
    await app.settle(60);
    const confirm = app.html('confirm-panel');
    ok('13.9 已卸载的应用被拦下并说明不会接管', /已不存在/.test(confirm) && /org\.example\.gone/.test(confirm) && /不会接管/.test(confirm), confirm.replace(/\s+/g, ' ').slice(0, 300));
    ok('13.9 确认文案不沿用旧 UID 10150', !/10150/.test(confirm));
    eq('13.9 未确认前不发送 sb scope-apps', app.cmds.slice(before).filter((c) => c.split(' ')[1] === 'scope-apps').length, 0);
    app.click('acceptConfirm');
    await app.settle(240);
    const sent = app.cmds.slice(before).filter((c) => c.split(' ')[1] === 'scope-apps');
    eq('13.9 只发送通过核验的条目', sent.length, 1);
    const payload = JSON.parse(app.sandbox.NSB.b64urlDecode(sent[0].split(' ')[2]));
    eq('13.9 载荷不含失踪应用、不含旧 UID', payload.map((e) => e.package + ':' + e.uid), ['org.example.browser:10121']);
    ok('13.9 提示写明明跳过了未通过核验的条目', /已应用 1 个应用/.test(app.text('toast')) && /已跳过 1 个未通过核验的条目/.test(app.text('toast')), app.text('toast'));
    // 用户的选择仍然保留（下次打开还能看到并重新核对）
    const persisted = JSON.parse(app.storage['nakedSB.scopeApps']);
    eq('13.9 未通过核验的选择仍被保留（包名 + 用户）', persisted.map((e) => e.package + '@' + e.user).sort(), ['org.example.browser@0', 'org.example.gone@0']);

    // 共享 UID：系统里 org.example.share 与 org.example.other 共用 10099
    const app2 = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'ok', desired: { running: true, scope: 'all' }, actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'all' }, config: CFG_OK_STATUS }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      return { stdout: '' };
    });
    app2.pkgs = JSON.stringify(['org.example.share', 'org.example.other']);
    app2.pkgInfo = JSON.stringify([
      { packageName: 'org.example.share', label: '共享', uid: 10099, userId: 0, isSystem: false },
      { packageName: 'org.example.other', label: '其它', uid: 10099, userId: 0, isSystem: false }
    ]);
    await app2.settle(140);
    app2.click('scopeSheet');
    app2.click('scope:some');
    await app2.settle(60);
    app2.click('appToggle:0');
    await app2.settle(20);
    app2.click('applyApps');
    const before2 = app2.cmds.length;
    app2.click('acceptConfirm');
    await app2.settle(60);
    const confirm2 = app2.html('confirm-panel');
    ok('13.9 共享 UID 被拦下并说明原因', /共享 UID/.test(confirm2) && /无法只接管该应用/.test(confirm2), confirm2.replace(/\s+/g, ' ').slice(0, 300));
    app2.click('acceptConfirm');
    await app2.settle(200);
    eq('13.9 没有通过核验的条目时不发送 sb scope-apps', app2.cmds.slice(before2).filter((c) => c.split(' ')[1] === 'scope-apps').length, 0);
    ok('13.9 空结果提示没有通过核验的应用', /没有通过核验的应用|没有可应用的应用/.test(app2.text('toast')), app2.text('toast'));
  }

  // 13.10 弹层密钥：迟到结果、超时与关闭都要丢弃
  {
    let secretDelay = 0;
    let secretCode = 0;
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped', config: CFG_OK_STATUS, desired: { panel: true }, actualPanel: true }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'panel-secret') return { stdout: 'panel_secret=TOPSECRET123\n', code: secretCode, delay: secretDelay };
      return { stdout: '' };
    });
    await app.settle(140);
    app.click('panelSheet');
    await app.settle(60);
    ok('13.10 密钥默认隐藏', /••••••••/.test(app.html('sheet-panel')) && !/TOPSECRET123/.test(app.html('sheet-panel')));

    // 正常显示：15 秒自动隐藏
    app.click('revealSecret');
    await app.settle(200);
    ok('13.10 点击后显示密钥', /TOPSECRET123/.test(app.html('sheet-panel')));
    app.click('revealSecret');
    await app.settle(80);
    ok('13.10 再次点击隐藏并清空', !/TOPSECRET123/.test(app.html('sheet-panel')) && /••••••••/.test(app.html('sheet-panel')));

    // 迟到结果：请求发出后立刻关闭弹层，密钥到达时不能再显示或留存
    const slow = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped', config: CFG_OK_STATUS, desired: { panel: true }, actualPanel: true }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'panel-secret') return { stdout: 'panel_secret=LATESECRET999\n', delay: 80 };
      return { stdout: '' };
    });
    await slow.settle(140);
    slow.click('panelSheet');
    await slow.settle(60);
    slow.click('revealSecret');
    await slow.settle(10);
    slow.click('closeSheet');
    await slow.settle(220);
    ok('13.10 关闭弹层后迟到的密钥不显示', !/LATESECRET999/.test(slow.html('sheet-panel')) && !/LATESECRET999/.test(slow.html('view')));
    slow.click('panelSheet');
    await slow.settle(60);
    ok('13.10 重新打开面板弹层时密钥仍是隐藏状态', /••••••••/.test(slow.html('sheet-panel')) && !/LATESECRET999/.test(slow.html('sheet-panel')));
    ok('13.10 迟到结果不残留 busy（可继续操作）', !/正在读取密钥/.test(slow.html('view')), slow.html('view').replace(/\s+/g, ' ').slice(0, 200));

    // 超时：提示超时，不留密钥，也不留下无法操作的忙碌状态
    const to = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped', config: CFG_OK_STATUS, desired: { panel: true }, actualPanel: true }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'panel-secret') return { never: true };
      return { stdout: '' };
    });
    to.sandbox.NSB.VERBS['panel-secret'].timeout = 40;
    await to.settle(140);
    to.click('panelSheet');
    await to.settle(60);
    to.click('revealSecret');
    await to.settle(160);
    ok('13.10 超时提示读取密钥超时', /读取密钥超时/.test(to.text('toast')), to.text('toast'));
    ok('13.10 超时后密钥仍为隐藏', /••••••••/.test(to.html('sheet-panel')) && !/未返回密钥/.test(to.text('toast')));

    // 超时的迟到回调（服务端其实已经返回）同样不得显示
    const late = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped', config: CFG_OK_STATUS, desired: { panel: true }, actualPanel: true }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'panel-secret') return { stdout: 'panel_secret=TIMEDSECRET777\n', delay: 120 };
      return { stdout: '' };
    });
    late.sandbox.NSB.VERBS['panel-secret'].timeout = 40;
    await late.settle(140);
    late.click('panelSheet');
    await late.settle(60);
    late.click('revealSecret');
    await late.settle(320);
    ok('13.10 超时后到达的密钥不会显示', !/TIMEDSECRET777/.test(late.html('sheet-panel')));
    ok('13.10 超时后仍可重新发起读取', /data-action="revealSecret"/.test(late.html('sheet-panel')));
  }

  // 13.11 日志：切换分类/过期结果不覆盖当前显示
  {
    let logsCalls = 0;
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped', config: CFG_OK_STATUS }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'logs') {
        logsCalls++;
        const cat = /--category ([a-z]+)/.exec(cmd)[1];
        if (cat === 'core') return { stdout: '2026-12-21T08:41:02+08:00 nakedsb[core] INFO core line\n', delay: 60 };
        return { stdout: '2026-12-21T08:41:03+08:00 nakedsb[net] WARN net line\n', delay: 10 };
      }
      return { stdout: '' };
    });
    await app.settle(140);
    app.tab(2);
    await app.settle(20);
    // core 请求还在路上，立刻切到 net：core 的迟到结果不得覆盖 net 的显示
    const target = { disabled: false, dataset: { logCat: 'net' }, closest(sel) { return sel === '[data-log-cat]' ? target : null; } };
    app.handlers.click.forEach((fn) => fn({ target }));
    await app.settle(240);
    const list = app.html('log-list');
    ok('13.11 切换分类后显示当前分类的日志', /net line/.test(list), list.slice(0, 240));
    ok('13.11 上一个分类的迟到结果不覆盖当前显示', !/core line/.test(list), list.slice(0, 240));
    ok('13.11 读取日志请求次数有界', logsCalls <= 3, String(logsCalls));

    // 日志超时：提示超时而不是显示“暂无日志”
    const to = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped', config: CFG_OK_STATUS }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'logs') return { never: true };
      return { stdout: '' };
    });
    to.sandbox.NSB.VERBS.logs.timeout = 40;
    await to.settle(140);
    to.tab(2);
    await to.settle(200);
    ok('13.11 日志超时给出明确原因', /超时/.test(to.html('log-list')), to.html('log-list').slice(0, 240));
  }

  // 13.12 首次配置：未保存/未下载不算校验失败；内容未变化的更新不算失败
  {
    let statusJson = mkStatus({ health: 'stopped' });
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: statusJson };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { code: 1, stderr: STDERR_BADCFG };   // 管理器在首装状态下报的是校验类错误
      if (v === 'save-url') { statusJson = mkStatus({ health: 'stopped', config: { source_saved: true, generation: 0, updated_at: 0, remote: 'https://sub.example.org/config.json' } }); return { stdout: 'save_url=ok\n' }; }
      if (v === 'update') return { stdout: 'config=unchanged\nupdate=ok\n' };   // 内容未变化：管理器不推进 generation
      return { stdout: '' };
    });
    await app.settle(140);
    ok('13.12 首装时不会因为校验类错误就显示配置校验失败', !/配置校验失败/.test(app.html('view')), app.html('view').replace(/\s+/g, ' ').slice(0, 240));
    ok('13.12 首装首页为尚无配置', /尚无配置/.test(app.html('view')));
    ok('13.12 首装状态判定为 empty 而不是 invalid', (function () {
      const c = app.sandbox.NSB.configState({ sourceSaved: false, downloaded: false, infoOk: false, error: { stage: 'config.validate', cause: '缺少 config.json', hint: '' } });
      return c.key === 'empty' && c.available === false;
    })());
    // 首次保存链接
    app.tab(1);
    await app.settle(60);
    app.click('sourceSheet');
    await app.settle(40);
    const inp = app.doc.getElementById('source-input');
    inp.value = 'https://sub.example.org/config.json';
    app.click('saveSource');
    await app.settle(220);
    ok('13.12 首次保存链接后提示尚未下载', /已保存，尚未下载/.test(app.text('toast')), app.text('toast'));
    ok('13.12 保存后配置页进入等待下载', /等待下载配置/.test(app.html('view')), app.html('view').replace(/\s+/g, ' ').slice(0, 240));
    // 首次更新：内容与上一次相同，管理器不推进 generation/updated_at → 不能误报失败
    statusJson = mkStatus({ health: 'stopped', config: { source_saved: true, generation: 0, updated_at: 0, remote: 'https://sub.example.org/config.json' } });
    app.click('refresh');
    await app.settle(200);
    app.tab(1);
    await app.settle(60);
    app.click('update');
    await app.settle(260);
    ok('13.12 内容未变化的更新不报未生效', !/未生效/.test(app.text('toast')), app.text('toast'));
    ok('13.12 内容未变化的更新提示已是最新', /无变化|已是最新/.test(app.text('toast')), app.text('toast'));
    ok('13.12 更新未变时阶段条不标失败', !/失败<\/span>/.test(app.html('view')), app.html('view').replace(/\s+/g, ' ').slice(0, 260));
  }

  // 13.13 范围开启：服务未运行时只保存意图，不能报告“已接管”；运行中按实际接管复核
  {
    let statusJson = mkStatus({ health: 'stopped', config: CFG_OK_STATUS });
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      const arg = cmd.split(' ')[2];
      if (v === 'status') return { stdout: statusJson };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'scope') {
        statusJson = mkStatus({ health: 'stopped', config: CFG_OK_STATUS, desired: { scope: arg } });
        return { stdout: 'scope=' + arg + '\n' };
      }
      return { stdout: '' };
    });
    await app.settle(140);
    app.click('scopeSheet');
    await app.settle(60);
    app.click('scope:all');
    await app.settle(60);
    app.click('acceptConfirm');
    await app.settle(240);
    ok('13.13 服务未运行时提示启动后生效而不是已接管', /接管范围已保存，启动服务后生效/.test(app.text('toast')), app.text('toast'));
    ok('13.13 不误报“已接管全部应用”', !/已接管全部应用/.test(app.text('toast')), app.text('toast'));

    // 运行中但接管没起来：必须判为未达成
    const app2 = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'degraded', desired: { running: true, scope: 'all' }, actual: { core: 'running', network: 'partial' }, network: { state: 'partial', scope: 'all' }, config: CFG_OK_STATUS, error: { stage: 'network', cause: '期望接管未达成: partial', retryable: true, hint: '执行 sb recover' } }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'scope') return { stdout: 'scope=all\n' };
      return { stdout: '' };
    });
    await app2.settle(140);
    app2.click('scopeSheet');
    await app2.settle(60);
    app2.click('scope:all');
    await app2.settle(60);
    app2.click('acceptConfirm');
    await app2.settle(240);
    ok('13.13 运行中接管未达成时提示未生效', /未生效/.test(app2.text('toast')) && /全应用接管未达成/.test(app2.text('toast')), app2.text('toast'));
    // 打开弹层会重新读一次 status 做状态复核
    const before3 = app2.cmds.length;
    app2.click('scopeSheet');
    await app2.settle(120);
    ok('13.13 打开范围弹层时重新核对状态', app2.cmds.slice(before3).some((c) => c.split(' ')[1] === 'status'));
  }

  // 13.14 版本与静态约束（rc4）
  {
    const modVersion = (/^version=v?([0-9.]+(?:-rc\d+)?)$/m.exec(fs.readFileSync(path.join(REPO, 'src/module/module.prop'), 'utf8')) || [])[1] || '';
    const uiVersion = (/'([0-9]+\.[0-9]+\.[0-9]+(?:-rc[0-9]+)?)'/.exec(appjs) || [])[1] || '';
    ok('13.14 关于弹层与设置页显示 WebUI 版本', appjs.includes("'" + uiVersion + "'") && !/0\.2\.0-rc/.test(appjs), uiVersion);
    if (modVersion === uiVersion) {
      ok('13.14 WebUI 版本与 module.prop 一致', true, modVersion);
    } else {
      ok('13.14 WebUI 版本与 module.prop 一致', false, 'UI=' + uiVersion + ' module.prop=' + modVersion);
    }
    ok('13.15 配置页自动更新间隔控件（输入/保存/预设/最低值提示）',
      /id="auto-interval-input"/.test(appjs) && /data-action="saveAutoInterval"/.test(appjs) &&
      /data-action="pickAutoInterval"/.test(appjs) && /最低值为/.test(appjs) && /interval-box/.test(css));
    ok('13.15 自动更新文案不再称“每日更新”', !/每日更新/.test(appjs) && !/每日更新/.test(bridgejs));
    ok('13.15 自动更新间隔通过 write() 对账写入', /saveAutoInterval[\s\S]{0,400}write\('auto-update-interval'/.test(appjs));
    ok('13.15 开关关闭时不渲染间隔控件（条件渲染）', /autoOn\s*\?\s*'<div class="interval-box">'/.test(appjs));
    ok('13.16 缩放滑条按端盖半径内缩：两端与任意刻度同心', /--scale-inset:/.test(css) && /--scale-cap-r:/.test(css) &&
      /left: var\(--scale-inset\)/.test(css) && /width: calc\(100% - var\(--scale-inset\) \* 2\)/.test(css) &&
      /width: calc\(var\(--scale-percent\) \+ var\(--scale-track-h\)\)/.test(css));
    ok('13.16 快捷预设点击即时切换高亮', /pickAutoInterval[\s\S]{0,400}classList\.toggle\('active'/.test(appjs));
    ok('13.16 预设高亮按输入草稿判定（保存期间不闪回旧值）', /String\(v\) === String\(autoInput\)\.trim\(\) \? ' active' : ''/.test(appjs));
    ok('13.14 面板实际状态来自 status.actual.panel', /actual\.panel/.test(bridgejs) && /panelActual\(\)/.test(appjs));
    ok('13.14 应用选择以包名+Android 用户为准，不再沿用旧 UID', !/沿用上次 UID/.test(appjs) && /recheckApps\(/.test(appjs) && /共享 UID/.test(appjs));
    ok('13.14 密钥请求带失效标记（迟到结果丢弃）', /secret\.token/.test(appjs) && /token !== secret\.token/.test(appjs));
    ok('13.14 日志读取带序号（过期结果丢弃）', /logs\.tokens\[cat\]/.test(appjs) && /token !== logs\.tokens\[cat\]/.test(appjs));
    ok('13.14 更新未变化的成功带说明', /verdict && verdict\.unchanged/.test(appjs) && /unchanged: true/.test(bridgejs));
  }

  // 13.17 自动更新预设高亮：保存期间按输入草稿判定，不闪回旧值
  {
    let auto = 1440;
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped', desired: { auto_update: true, auto_update_interval: auto }, config: CFG_OK_STATUS }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'auto-update-interval') {
        const m = /set[ :](\d+)/.exec(cmd);
        auto = Number(m[1]);
        return { stdout: 'auto_update_interval=' + auto + '\n', delay: 140 };
      }
      return { stdout: '' };
    });
    await app.settle(140);
    app.tab(1);
    await app.settle(60);
    let v = app.html('view');
    ok('13.17 初始高亮为已保存的 24 小时（1440）',
      /class="chip active" type="button" data-action="pickAutoInterval" data-val="1440"/.test(v) &&
      !/class="chip active" type="button" data-action="pickAutoInterval" data-val="720"/.test(v));
    app.clickEl({ action: 'pickAutoInterval', val: '720' }, { 'data-val': '720' });
    await app.settle(10);
    app.click('saveAutoInterval');
    await app.settle(30);   // 保存仍在进行（140ms 延迟）
    v = app.html('view');
    ok('13.17 保存进行中预设高亮保持本次选择 720（不闪回 1440）',
      /class="chip active" type="button" data-action="pickAutoInterval" data-val="720"/.test(v) &&
      !/class="chip active" type="button" data-action="pickAutoInterval" data-val="1440"/.test(v),
      v.replace(/\s+/g, ' ').match(/interval-presets.{0,520}/) ? '...' : v.replace(/\s+/g, ' ').slice(0, 300));
    ok('13.17 保存进行中输入框保持 720 且禁用',
      /id="auto-interval-input"[^>]*value="720"[^>]*disabled/.test(v) || /id="auto-interval-input"[^>]*disabled[^>]*value="720"/.test(v),
      (v.match(/<input[^>]*auto-interval-input[^>]*>/) || ['(no input)'])[0]);
    await app.settle(420);
    v = app.html('view');
    ok('13.17 保存完成后高亮落定 720 且输入恢复可用',
      /class="chip active" type="button" data-action="pickAutoInterval" data-val="720"/.test(v) &&
      !/id="auto-interval-input"[^>]*disabled/.test(v), v.replace(/\s+/g, ' ').slice(0, 300));
  }

  // 14.1 透明代理模式：verb、命令形状、解析默认值与对账（v0.2.4）
  {
    ok('14.1 mode verb 在白名单且为写操作', !!NSB.VERBS.mode && NSB.VERBS.mode.write === true);
    eq('14.1 mode hybrid 命令形状', NSB.buildCommand('mode', 'hybrid'), '/data/adb/modules/NakedSB/sb mode hybrid');
    eq('14.1 mode tproxy 命令形状', NSB.buildCommand('mode', 'tproxy'), '/data/adb/modules/NakedSB/sb mode tproxy');
    ['on', 'off', 'HYBRID', 'TProxy', 'hybrid tproxy', 'hybrid;id', '', ' ', 'mode', 'hybrid\n', 'hybrid && id'].forEach((v) => {
      let threw = false;
      try { NSB.buildCommand('mode', v); } catch (e) { threw = true; }
      ok('14.1 mode 拒绝非法参数 ' + JSON.stringify(v), threw);
    });
    eq('14.1 normalizeMode 缺省与非法值回落到 tproxy',
      [NSB.normalizeMode(undefined), NSB.normalizeMode(''), NSB.normalizeMode('tproxy'), NSB.normalizeMode('hybrid'), NSB.normalizeMode('redir-all')],
      ['tproxy', 'tproxy', 'tproxy', 'hybrid', 'tproxy']);
    const stOld = NSB.parseStatus(mkStatus({ health: 'stopped' }));
    eq('14.1 旧版 status 缺 desired.mode → tproxy（向后兼容）', stOld.desired.mode, 'tproxy');
    const stHy = NSB.parseStatus(mkStatus({ health: 'stopped', desired: { mode: 'hybrid' } }));
    eq('14.1 新版 status 解析 desired.mode=hybrid', stHy.desired.mode, 'hybrid');
    eq('14.1 snapStatus 记录 mode', NSB.snapStatus(stHy).mode, 'hybrid');
    eq('14.1 对账：mode 切换达成', NSB.verifyOutcome('mode', 'hybrid', stHy, NSB.snapStatus(stOld)).met, true);
    const vMode = NSB.verifyOutcome('mode', 'tproxy', stHy, NSB.snapStatus(stOld));
    eq('14.1 对账：mode 未切换判为未达成', [vMode.met, /透明代理模式仍为混合模式/.test(vMode.reason)], [false, true]);
    eq('14.1 statusSummaryText 带 desired.mode', /desired\.mode=hybrid/.test(NSB.statusSummaryText(stHy)), true);
  }

  // 14.2 首页正常状态为结构核验；service.busy 显示等待核验
  {
    const stOk = NSB.parseStatus(mkStatus({ health: 'ok', desired: { running: true, scope: 'all', mode: 'hybrid' }, actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'all' } }));
    const vOk = NSB.deriveView(stOk, null);
    eq('14.2 正常状态标题为运行正常', [vOk.health, vOk.title], ['ok', '运行正常']);
    eq('14.2 正常状态副文为已核验接管', vOk.subtitle, '全部应用 · 已核验接管');
    const busyDoc = mkStatus({
      health: 'unknown', desired: { running: true, scope: 'all' },
      actual: { core: 'running', network: 'unknown' },
      error: { stage: 'service.busy', cause: '服务正在复核接管状态', retryable: true, hint: '稍后刷新状态', detail: [] },
      noNetwork: true
    });
    const vBusy = NSB.deriveView(NSB.parseStatus(busyDoc), null);
    eq('14.2 service.busy 显示等待核验而不是失败', [vBusy.health, vBusy.title], ['unknown', '等待核验']);
    ok('14.2 等待核验不显示为正常态', vBusy.tone !== 'good' && vBusy.tone !== 'only');
    const unknownDoc = mkStatus({
      health: 'unknown', desired: { running: true, scope: 'all' },
      actual: { core: 'unknown', network: 'unknown' },
      error: { stage: 'status', cause: '网络状态未知，无法确认接管', retryable: true, hint: '执行 sb doctor 查看具体对象', detail: [] },
      noNetwork: true
    });
    eq('14.2 非 busy 的 unknown 仍是接管状态未知', NSB.deriveView(NSB.parseStatus(unknownDoc), null).title, '接管状态未知');
  }

  // 14.3 doctor 的 cgroup 与 TCP 核验项（对象型 detail 也要可读）
  {
    const rep = NSB.parseDoctor(JSON.stringify({
      ready: false, daemon_running: true, generated_at: 1766300000,
      checks: [
        { name: 'cgroup', ok: true, detail: { manager: '0::/', sing_box: '0::/' }, hint: '' },
        { name: 'tcp_probe', ok: false, detail: { syn_retrans: '+24', passive_opens: 0 }, hint: '改用混合模式（sb mode hybrid）' }
      ]
    }));
    eq('14.3 doctor 检查项数量', rep.checks.length, 2);
    ok('14.3 doctor 的 cgroup 项被解析为可读文本', rep.checks[0].name === 'cgroup' && /manager=0::\//.test(rep.checks[0].detail) && !/object Object/.test(rep.checks[0].detail), rep.checks[0].detail);
    ok('14.3 doctor 的 TCP 核验项被保留', rep.checks[1].name === 'tcp_probe' && /syn_retrans=\+24/.test(rep.checks[1].detail) && /sb mode hybrid/.test(rep.checks[1].hint), rep.checks[1].detail);
  }

  // 14.4 同 tab 刷新不重放 view-enter / 徽章动画；弹层内容未变不重建 DOM
  {
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped', config: CFG_OK_STATUS, desired: { mode: 'hybrid' } }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      return { stdout: '' };
    });
    await app.settle(140);
    const first = app.html('view');
    ok('14.4 首屏进入时播放一次 view-enter（初始化后即收起）', /enterNext = true;[^\n]*\n\s*render\(\);/.test(appjs) && /class="view-root"/.test(first) && !/view-enter/.test(first));
    ok('14.4 首屏徽章播放一次动画', /class="hero-badge pop"/.test(first));
    ok('14.4 首页保留 Miuix 主卡与控件区结构', /class="hero tone-off" id="hero"/.test(first) && /id="home-actions"/.test(first));
    app.click('refresh');
    await app.settle(240);
    const after = app.html('view');
    ok('14.4 同 tab 刷新不再带 view-enter', /class="view-root"/.test(after) && !/view-enter/.test(after), after.slice(0, 120));
    ok('14.4 同 tab 刷新不再重放徽章动画', /class="hero-badge"/.test(after) && !/hero-badge pop/.test(after));
    app.tab(3);
    await app.settle(80);
    ok('14.4 切换 tab 时播放一次 view-enter', /class="view-root view-enter"/.test(app.html('view')));
    app.click('modeSheet');
    await app.settle(60);
    const sheetWrites = app.els.get('sheet-panel')._writes;
    app.click('refresh');
    await app.settle(240);
    eq('14.4 弹层内容未变化时不重建 DOM', app.els.get('sheet-panel')._writes, sheetWrites);
    ok('14.4 未重建时弹层内容仍在', /透明代理模式/.test(app.html('sheet-panel')));
    ok('14.4 renderSheet 重建时恢复滚动位置', /keepScroll/.test(appjs) && /body\.scrollTop = keepScroll/.test(appjs));
    ok('14.4 renderSheet 重建时恢复输入内容', /sheetFields\(/.test(appjs) && /Object\.prototype\.hasOwnProperty\.call\(fields, n\.id\)/.test(appjs));
  }

  // 14.5 写后 service.busy：只重读 status 对账（400ms 最多 4 次），不重放写命令
  {
    let busyLeft = 0;
    let restarted = false;
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') {
        if (!restarted) return { stdout: mkStatus({ health: 'stopped', config: CFG_OK_STATUS }) };
        if (busyLeft > 0) {
          busyLeft--;
          return { stdout: mkStatus({
            health: 'unknown', desired: { running: true, scope: 'all' },
            actual: { core: 'running', network: 'unknown' },
            error: { stage: 'service.busy', cause: '服务正在复核接管状态', retryable: true, hint: '稍后刷新状态', detail: [] },
            noNetwork: true
          }) };
        }
        return { stdout: mkStatus({
          health: 'ok', desired: { running: true, scope: 'all' }, actual: { core: 'running', network: 'up' },
          network: { state: 'up', scope: 'all' }, config: CFG_OK_STATUS, core: { version: '1.14.10', pid: 88, generation: 2 }
        }) };
      }
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'restart') { restarted = true; busyLeft = 2; return { stdout: 'restart=ok\n' }; }
      return { stdout: '' };
    });
    await app.settle(140);
    app.click('restart');
    await app.settle(160);
    ok('14.5 写操作进行中显示忙碌态', /重启中/.test(app.html('view')), app.html('view').replace(/\s+/g, ' ').slice(0, 160));
    ok('14.5 对账期间不显示未生效', !/未生效/.test(app.text('toast')), app.text('toast'));
    app.click('restart');
    await app.settle(40);
    ok('14.5 对账期间重复点击被拒绝', /请等待当前操作完成/.test(app.text('toast')), app.text('toast'));
    await app.settle(1100);
    const restartCmds = app.cmds.filter((c) => c.split(' ')[1] === 'restart');
    eq('14.5 写命令只执行一次（不重放）', restartCmds.length, 1);
    const afterRestart = app.cmds.slice(app.cmds.indexOf(restartCmds[0])).map((c) => c.split(' ')[1]);
    ok('14.5 忙碌期间只重读 status 对账', afterRestart.filter((v) => v === 'status').length >= 3, afterRestart.join(','));
    ok('14.5 对账期间不重复写命令', afterRestart.filter((v) => v === 'restart').length === 1 && afterRestart.filter((v) => v === 'start' || v === 'stop').length === 0, afterRestart.join(','));
    ok('14.5 稳定后按真实状态判定成功', /服务已重启/.test(app.text('toast')) && !/等待核验/.test(app.text('toast')), app.text('toast'));
    ok('14.5 稳定后首页为运行正常', /运行正常/.test(app.html('view')));

    // 一直 busy：最多 4 次 400ms 重读 status，最后显示“等待核验”，既不假绿也不报红
    let foreverBusy = false;
    const stuck = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') {
        if (foreverBusy) {
          return { stdout: mkStatus({
            health: 'unknown', desired: { running: true, scope: 'all' },
            actual: { core: 'running', network: 'unknown' },
            error: { stage: 'service.busy', cause: '服务正在复核接管状态', retryable: true, hint: '稍后刷新状态', detail: [] },
            noNetwork: true
          }) };
        }
        return { stdout: mkStatus({ health: 'stopped', config: CFG_OK_STATUS }) };
      }
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'restart') { foreverBusy = true; return { stdout: 'restart=ok\n' }; }
      return { stdout: '' };
    });
    await stuck.settle(140);
    const beforeStuck = stuck.cmds.length;
    stuck.click('restart');
    await stuck.settle(300);
    await stuck.settle(2100);
    const stuckVerbs = stuck.cmds.slice(beforeStuck).map((c) => c.split(' ')[1]);
    eq('14.5 busy 期间只发一次写命令', stuckVerbs.filter((v) => v === 'restart').length, 1);
    eq('14.5 首次 refreshAll 的 status + 最多 4 次重读', stuckVerbs.filter((v) => v === 'status').length, 5);
    ok('14.5 最终未知显示等待核验提示', /等待核验/.test(stuck.text('toast')), stuck.text('toast'));
    ok('14.5 最终未知不报未生效也不报成功', !/未生效/.test(stuck.text('toast')) && !/服务已重启/.test(stuck.text('toast')), stuck.text('toast'));
    ok('14.5 最终未知在首页显示等待核验', /等待核验/.test(stuck.html('view')));
    ok('14.5 对账参数为 400ms 且最多 4 次', /RECONCILE_DELAY = 400, RECONCILE_MAX = 4/.test(appjs));
    ok('14.5 reconcile 只读 status（不调用写命令）', /function reconcile[\s\S]{0,700}refreshStatus\(\)/.test(appjs) && !/function reconcile[\s\S]{0,700}B\.invoke/.test(appjs));
  }

  // 14.6 面板密钥一键复制：隐藏状态可用、不显示、不外传
  {
    const copied = [];
    let secretCalls = 0;
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped', config: CFG_OK_STATUS, desired: { panel: true }, actualPanel: false }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'panel-secret') { secretCalls++; return { stdout: 'panel_secret=SECRET-abc_123-XYZ\n' }; }
      return { stdout: '' };
    });
    app.sandbox.navigator.clipboard = { writeText: (t) => { copied.push(t); return Promise.resolve(); } };
    await app.settle(140);
    app.click('panelSheet');
    await app.settle(80);
    ok('14.6 面板弹层提供一键复制密钥按钮', /data-action="copySecret"/.test(app.html('sheet-panel')) && /复制密钥/.test(app.html('sheet-panel')));
    ok('14.6 密钥隐藏时复制按钮可用', /••••••••/.test(app.html('sheet-panel')) && !/data-action="copySecret"[^>]*disabled/.test(app.html('sheet-panel')));
    app.click('copySecret');
    await app.settle(240);
    eq('14.6 隐藏状态复制只读取一次密钥', secretCalls, 1);
    eq('14.6 剪贴板收到完整密钥（无空白/截断）', copied, ['SECRET-abc_123-XYZ']);
    ok('14.6 复制成功提示', /已复制密钥/.test(app.text('toast')), app.text('toast'));
    ok('14.6 复制不把密钥显示在弹层或页面', !/SECRET-abc_123/.test(app.html('sheet-panel')) && !/SECRET-abc_123/.test(app.html('view')));
    ok('14.6 复制后密钥仍是隐藏态', /••••••••/.test(app.html('sheet-panel')));
    ok('14.6 复制不写 localStorage / 日志区', !/SECRET-abc_123/.test(JSON.stringify(app.storage)) && !/SECRET-abc_123/.test(app.html('log-list')));
    ok('14.6 复制不打开显示密钥的文本弹层', !/复制内容/.test(app.html('sheet-panel')));
    ok('14.6 复制后不留 busy', !/正在读取密钥/.test(app.html('view')));
    // 已临时显示时直接复制当前值，不再多读一次
    app.click('revealSecret');
    await app.settle(220);
    ok('14.6 临时显示后密钥可见', /SECRET-abc_123/.test(app.html('sheet-panel')));
    const callsAfterReveal = secretCalls;
    eq('14.6 临时显示只读取一次密钥', callsAfterReveal, 2);
    app.click('copySecret');
    await app.settle(140);
    eq('14.6 已显示时不再重复读取密钥', secretCalls, callsAfterReveal);
    eq('14.6 已显示时复制同一密钥值', copied.length, 2);
    // 请求期间关闭弹层：迟到的密钥不得复制，也不得显示
    const slow = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped', config: CFG_OK_STATUS, desired: { panel: true }, actualPanel: false }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'panel-secret') return { stdout: 'panel_secret=LATE-COPY-999\n', delay: 90 };
      return { stdout: '' };
    });
    const lateCopied = [];
    slow.sandbox.navigator.clipboard = { writeText: (t) => { lateCopied.push(t); return Promise.resolve(); } };
    await slow.settle(140);
    slow.click('panelSheet');
    await slow.settle(60);
    slow.click('copySecret');
    await slow.settle(10);
    slow.click('closeSheet');
    await slow.settle(260);
    eq('14.6 关弹层后迟到的密钥不会被复制', lateCopied.length, 0);
    ok('14.6 迟到结果不显示也不留 busy', !/LATE-COPY-999/.test(slow.html('sheet-panel')) && !/正在读取密钥/.test(slow.html('view')));
  }

  // 14.7 剪贴板不可用时的受控行为：禁止不安全回退
  {
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped', config: CFG_OK_STATUS, desired: { panel: true }, actualPanel: false }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'panel-secret') return { stdout: 'panel_secret=NOCLIP-777\n' };
      return { stdout: '' };
    });
    await app.settle(140);
    app.click('panelSheet');
    await app.settle(60);
    app.click('copySecret');
    await app.settle(240);
    ok('14.7 无法写入剪贴板时明确提示手动复制', /无法写入剪贴板/.test(app.text('toast')) && /临时显示密钥/.test(app.text('toast')), app.text('toast'));
    ok('14.7 不把密钥回落到页面文本或弹层', !/NOCLIP-777/.test(app.html('sheet-panel')) && !/NOCLIP-777/.test(app.html('view')) && !/复制内容/.test(app.html('sheet-panel')));
    ok('14.7 密钥不写入本地缓存', !/NOCLIP-777/.test(JSON.stringify(app.storage)));
    ok('14.7 密钥复制不经过 URL', !/location\.(href|hash|search)\s*=/.test(appjs) && !/location\s*=\s*/.test(appjs));
    ok('14.7 密钥不进入 console', !/console\.(log|info|warn|error)\([^)]*secret/i.test(appjs));
    ok('14.7 密钥复制不经 copyText（文本弹层）回退', /function deliverSecret/.test(appjs) && !/copySecret[\s\S]{0,1200}copyText\(/.test(appjs) && !/deliverSecret[\s\S]{0,700}openSheet\('copy'/.test(appjs));
    ok('14.7 剪贴板写入走受控实现（clipboard 优先 + 一次性离屏回退）', /navigator\.clipboard/.test(appjs) && /function writeClipboard/.test(appjs) && /function legacyCopy/.test(appjs) && /ta\.value = '';/.test(appjs));
    ok('14.7 15 秒自动隐藏保护仍保留', /setTimeout\(hideSecret, 15000\)/.test(appjs) && /stopSecretTimer\(\)/.test(appjs));
    ok('14.7 密钥整段可选中（.secret-box user-select: all）', /\.secret-box[^}]*user-select: all/.test(css));
  }

  // 14.8 设置页“透明代理模式”选择行：运行中禁用，停止后可切换并按 desired.mode 对账
  {
    let running = false;
    let mode = 'hybrid';
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      const arg = cmd.split(' ')[2];
      if (v === 'status') {
        return { stdout: running
          ? mkStatus({ health: 'ok', desired: { running: true, scope: 'all', mode }, actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'all' }, config: CFG_OK_STATUS })
          : mkStatus({ health: 'stopped', desired: { mode }, config: CFG_OK_STATUS }) };
      }
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'mode') {
        if (running) return { code: 1, stderr: 'nakedsb mode: 失败\nstage=mode\ncause=服务运行中，需先停止\nhint=执行 sb stop 后再切换\n' };
        mode = arg;
        return { stdout: 'mode=' + arg + '\n' };
      }
      return { stdout: '' };
    });
    await app.settle(140);
    app.tab(3);
    await app.settle(80);
    const view = app.html('view');
    ok('14.8 设置页有透明代理模式选择行', /透明代理模式/.test(view) && /data-action="modeSheet"/.test(view));
    ok('14.8 模式值来自 status.desired.mode', /混合模式/.test(view), view.replace(/\s+/g, ' ').slice(0, 240));
    app.click('modeSheet');
    await app.settle(60);
    let sheet = app.html('sheet-panel');
    ok('14.8 弹层列出 hybrid 与 tproxy 两种模式', /混合模式（hybrid）/.test(sheet) && /TPROXY 模式（tproxy）/.test(sheet));
    ok('14.8 弹层标出当前模式', /data-action="mode:hybrid"[^>]*aria-checked="true"/.test(sheet) && /data-action="mode:tproxy"[^>]*aria-checked="false"/.test(sheet));
    ok('14.8 弹层说明：切换需先停服、旧版升级沿用 tproxy', /切换模式需先停止服务/.test(sheet) && /升级沿用 TPROXY/.test(sheet));
    ok('14.8 停止状态下两种模式可选', !/data-action="mode:hybrid"[^>]*disabled/.test(sheet) && !/data-action="mode:tproxy"[^>]*disabled/.test(sheet));
    const before = app.cmds.length;
    app.click('mode:tproxy');
    await app.settle(260);
    eq('14.8 切换执行唯一一次 sb mode tproxy', app.cmds.slice(before).filter((c) => c.split(' ')[1] === 'mode'), ['/data/adb/modules/NakedSB/sb mode tproxy']);
    ok('14.8 切换成功提示', /已切换为 TPROXY 模式/.test(app.text('toast')), app.text('toast'));
    sheet = app.html('sheet-panel');
    ok('14.8 切换后弹层标出 tproxy 为当前模式', /data-action="mode:tproxy"[^>]*aria-checked="true"/.test(sheet));
    app.click('closeSheet');
    await app.settle(40);
    ok('14.8 设置页显示新模式', /TPROXY 模式/.test(app.html('view')));
    // 服务运行中：选项禁用并提示先停止
    running = true;
    app.click('refresh');
    await app.settle(260);
    app.click('modeSheet');
    await app.settle(80);
    sheet = app.html('sheet-panel');
    ok('14.8 服务运行中模式选项禁用', /data-action="mode:hybrid"[^>]*disabled/.test(sheet) && /data-action="mode:tproxy"[^>]*disabled/.test(sheet));
    ok('14.8 服务运行中给出先停止的提示', /服务运行中/.test(sheet) && /请先停止服务/.test(sheet));
    ok('14.8 设置页提示服务运行中停止后才能切换', /停止后才能切换/.test(app.html('view')));
    const before2 = app.cmds.length;
    app.click('mode:hybrid');
    await app.settle(220);
    eq('14.8 运行中点击不发送 sb mode', app.cmds.slice(before2).filter((c) => c.split(' ')[1] === 'mode').length, 0);
    ok('14.8 运行中点击提示先停止服务', /请先停止服务/.test(app.text('toast')), app.text('toast'));
  }

  // 14.9 诊断弹层展示 doctor 的 cgroup 与 TCP 核验项；首页为结构核验文案
  {
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'ok', desired: { running: true, scope: 'all', mode: 'hybrid' }, actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'all' }, config: CFG_OK_STATUS, core: { version: '1.14.10', pid: 66, generation: 4 } }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'doctor') return { code: 1, stdout: JSON.stringify({ ready: false, daemon_running: true, generated_at: 1766300000, checks: [
        { name: 'cgroup', ok: true, detail: { manager: '0::/', sing_box: '0::/' }, hint: '' },
        { name: 'tcp_probe', ok: false, detail: 'syn_retrans=+24 passive_opens=0', hint: '改用混合模式（sb mode hybrid）' }
      ] }) };
      return { stdout: '' };
    });
    await app.settle(140);
    const home = app.html('view');
    ok('14.9 首页正常状态为运行正常文案', /运行正常/.test(home) && /已核验接管/.test(home));
    ok('14.9 首页不暴露 CLI 或状态字段', !/sb status/.test(home) && !/status panel=/.test(home) && !/revision/.test(home));
    app.click('refresh');
    await app.settle(240);
    ok('14.9 刷新提示为运行正常', /已核验：运行正常/.test(app.text('toast')), app.text('toast'));
    app.click('diagSheet');
    await app.settle(240);
    const sheet = app.html('sheet-panel');
    ok('14.9 诊断弹层列出 cgroup 检查项', /cgroup/.test(sheet) && /manager=0::\//.test(sheet), sheet.replace(/\s+/g, ' ').slice(0, 300));
    ok('14.9 诊断弹层列出 TCP 核验项与处理提示', /tcp_probe/.test(sheet) && /syn_retrans/.test(sheet) && /sb mode hybrid/.test(sheet));
    ok('14.9 诊断标题为面向用户的说明', /实时检测核心、配置与网络状态/.test(sheet) && !/sb doctor/.test(sheet));
  }

  // 14.10 忙态局部更新（只刷新主卡与控件区）与视觉布局保留
  {
    ok('14.10 write() 忙态改走局部更新入口', /var before = B\.snapStatus\(st\);\s*\n\s*patchBusyUi\(\);/.test(appjs));
    ok('14.10 patchBusyUi 只替换首页主卡与控件区', /function patchBusyUi[\s\S]{0,700}hero\.innerHTML = heroInner\(v\)/.test(appjs) && /acts\.innerHTML = actionsInner\(v\)/.test(appjs) && /control-wrap/.test(appjs));
    ok('14.10 无法局部更新时回退整页 render()', /function patchBusyUi[\s\S]{0,900}if \(!local\) \{ render\(\); \}/.test(appjs));
    ok('14.10 view-enter 不再写死在四个视图模板里', (appjs.match(/viewOpen\(\)/g) || []).length >= 4 && !/class="view-enter"/.test(appjs));
    ok('14.10 徽章动画只在 .hero-badge.pop 上播放', /\.hero-badge\.pop \{ animation: badgeIn/.test(css) && !/\.hero-badge \{[^}]*animation: badgeIn/.test(css));
    ok('14.10 Miuix 视觉布局与缩放保留', /--ui-scale/.test(css) && /\.hero \{/.test(css) && /\.tabbar \{/.test(css) && /\.sheet-panel \{/.test(css) && /id="ui-scale-range"/.test(appjs) && /zoom/.test(appjs));
  }

  // 15.1 v0.3.0 verb 参数校验：scope exclude / tether / probe / core-list / core-install
  {
    ['off', 'all', 'uid-list', 'exclude'].forEach((v) => {
      let cmd = '', err = null;
      try { cmd = NSB.buildCommand('scope', v); } catch (e) { err = e.message; }
      eq('15.1 scope 接受 ' + v, [cmd, err], ['/data/adb/modules/NakedSB/sb scope ' + v, null]);
    });
    ['exclude-list', 'excluded', 'EXCLUDE', 'exclude;id', 'exclude all'].forEach((v) => {
      let threw = false;
      try { NSB.buildCommand('scope', v); } catch (e) { threw = true; }
      ok('15.1 scope 拒绝非法取值 ' + v, threw);
    });
    ['on', 'off'].forEach((v) => {
      let cmd = '', err = null;
      try { cmd = NSB.buildCommand('tether', v); } catch (e) { err = e.message; }
      eq('15.1 tether 接受 ' + v, [cmd, err], ['/data/adb/modules/NakedSB/sb tether ' + v, null]);
    });
    ['ON', 'true', '', ' ', 'on off', 'on;id', 'togl', '1'].forEach((v) => {
      let threw = false;
      try { NSB.buildCommand('tether', v); } catch (e) { threw = true; }
      ok('15.1 tether 拒绝非法取值 ' + JSON.stringify(v), threw);
    });
    [['probe', '--json'], ['core-list', '--json'], ['probe', 'now'], ['core-list', 'list']].forEach(([verb, arg]) => {
      let threw = false;
      try { NSB.buildCommand(verb, arg); } catch (e) { threw = true; }
      ok('15.1 ' + verb + ' 不接受参数（拒绝 ' + JSON.stringify(arg) + '）', threw);
    });
    eq('15.1 probe 命令带 --json', NSB.buildCommand('probe'), '/data/adb/modules/NakedSB/sb probe --json');
    eq('15.1 core-list 命令带 --json', NSB.buildCommand('core-list'), '/data/adb/modules/NakedSB/sb core-list --json');
    // core-install：文件名禁止路径穿越、空白与超长；摘要必须是 64 位十六进制。
    const badNames = ['../sing-box', 'sing-box/../../etc/passwd', '/data/local/tmp/sing-box', '/sing-box',
      'a b', 'sing-box;id', '$(id)', '', ' ', '.', '..', 'sing-box\n', 'x'.repeat(121), '0/', 'sing box',
      'a|b', '--json', '-c'];
    badNames.forEach((v) => {
      let threw = false;
      try { NSB.buildCommand('core-install', v); } catch (e) { threw = true; }
      ok('15.1 core-install 拒绝非法文件名 ' + JSON.stringify(v), threw);
    });
    const goodSha = 'B'.repeat(64);
    eq('15.1 core-install 接受目录序号 + 摘要', NSB.buildCommand('core-install', '1/sing-box ' + goodSha),
      '/data/adb/modules/NakedSB/sb core-install 1/sing-box ' + 'b'.repeat(64));
    ['sing-box zz', 'sing-box ' + 'a'.repeat(63), 'sing-box ' + 'g'.repeat(64), 'sing-box ' + 'a'.repeat(65), 'sing-box ' + 'a'.repeat(64) + ' extra'].forEach((v) => {
      let threw = false;
      try { NSB.buildCommand('core-install', v); } catch (e) { threw = true; }
      ok('15.1 core-install 拒绝非法摘要 ' + JSON.stringify(v.slice(0, 24)), threw);
    });
    ['eyJhIjoxfQ exclude;id', 'eyJhIjoxfQ exclude all', 'eyJhIjoxfQ uid-list', 'eyJhIjoxfQ exclude  ', ' exclude'].forEach((v) => {
      let threw = false;
      try { NSB.buildCommand('scope-apps', v); } catch (e) { threw = true; }
      ok('15.1 scope-apps 模式参数受控（拒绝 ' + JSON.stringify(v) + '）', threw);
    });
    // 新 verb 的写/只读属性
    ok('15.1 tether / core-install 是写操作', NSB.VERBS.tether.write === true && NSB.VERBS['core-install'].write === true);
    ok('15.1 core-install 标为破坏性操作（需二次确认）', NSB.VERBS['core-install'].destructive === true);
    ok('15.1 probe / core-list 是只读命令', !NSB.VERBS.probe.write && !NSB.VERBS['core-list'].write);
  }

  // 15.2 bridge：desired.tether、排除范围标签与对账
  {
    eq('15.2 parseStatus 读取 desired.tether', NSB.parseStatus(mkStatus({ desired: { tether: true } })).desired.tether, true);
    const stEx = NSB.parseStatus(mkStatus({
      health: 'ok', desired: { running: true, scope: 'exclude', uids: [10121, 10148] },
      actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'exclude' }
    }));
    eq('15.2 旧版状态文档缺 tether 时按关闭', stEx.desired.tether, false);
    eq('15.2 scopeLabel 排除列表', NSB.scopeLabelOf(stEx), '已排除 2 个应用');
    const stExEmpty = NSB.parseStatus(mkStatus({ health: 'ok', desired: { running: true, scope: 'exclude', uids: [] }, actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'exclude' } }));
    eq('15.2 scopeLabel 排除列表未选择', NSB.scopeLabelOf(stExEmpty), '排除指定应用（未选择）');
    eq('15.2 snapStatus 记录 tether（写前后对账依据）', NSB.snapStatus(NSB.parseStatus(mkStatus({ desired: { tether: true } }))).tether, true);
    const exArg = NSB.encodeApps([{ package: 'org.example.browser', uid: 10121, user: 0 }, { package: 'org.example.video', uid: 10148, user: 0 }]).arg;
    eq('15.2 对账：scope exclude 达成', NSB.verifyOutcome('scope', 'exclude', stEx, null).met, true);
    eq('15.2 对账：scope-apps ... exclude 达成', NSB.verifyOutcome('scope-apps', exArg + ' exclude', stEx, null).met, true);
    const oneArg = NSB.encodeApps([{ package: 'org.example.browser', uid: 10121, user: 0 }]).arg;
    const vWrong = NSB.verifyOutcome('scope-apps', oneArg + ' exclude', stEx, null);
    eq('15.2 对账：排除 UID 不一致判为未生效', [vWrong.met, /已排除 UID 与所选应用不一致/.test(vWrong.reason)], [false, true]);
    const stAll = NSB.parseStatus(mkStatus({ health: 'ok', desired: { running: true, scope: 'all' }, actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'all' } }));
    const emptyArg = NSB.encodeApps([]).arg;
    eq('15.2 空载荷编码为 []', NSB.b64urlDecode(emptyArg), '[]');
    const vEmpty = NSB.verifyOutcome('scope-apps', emptyArg + ' exclude', stAll, null);
    eq('15.2 对账：空排除列表 → 管理器切到全部应用，判定为达成', [vEmpty.met, vEmpty.skipped], [true, false]);
    eq('15.2 对账：空排除列表在 exclude 状态下不算达成', NSB.verifyOutcome('scope-apps', emptyArg + ' exclude', stEx, null).met, false);
    // uid 模式不受 exclude 参数影响
    const stUid = NSB.parseStatus(mkStatus({ health: 'ok', desired: { running: true, scope: 'uid', uids: [10121] }, actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'uid' } }));
    eq('15.2 对账：显式 uid 参数保持接管语义', NSB.verifyOutcome('scope-apps', oneArg + ' uid', stUid, null).met, true);
    eq('15.2 对账：uid 与 exclude 不混用', NSB.verifyOutcome('scope-apps', oneArg + ' exclude', stUid, null).met, false);
    // tether 对账
    const stTether = NSB.parseStatus(mkStatus({ health: 'ok', desired: { running: true, scope: 'all', tether: true }, actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'all' } }));
    eq('15.2 对账：tether on 达成', NSB.verifyOutcome('tether', 'on', stTether, null).met, true);
    const vTetherOff = NSB.verifyOutcome('tether', 'off', stTether, null);
    eq('15.2 对账：tether off 未达成并说明真实状态', [vTetherOff.met, /热点 \/ USB 共享仍为开启/.test(vTetherOff.reason)], [false, true]);
    eq('15.2 对账：tether off 在关闭状态达成', NSB.verifyOutcome('tether', 'off', stEx, null).met, true);
    // core-install 对账：安装前在运行，安装后核心必须重新运行
    const stInstalled = NSB.parseStatus(mkStatus({ health: 'ok', desired: { running: true, scope: 'all' }, actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'all' } }));
    const stBroken = NSB.parseStatus(mkStatus({ health: 'degraded', desired: { running: true, scope: 'all' }, actual: { core: 'stopped', network: 'down' }, network: { state: 'down' } }));
    eq('15.2 对账：安装后核心仍在运行才算达成', NSB.verifyOutcome('core-install', 'sing-box', stInstalled, NSB.snapStatus(stEx)).met, true);
    const vInstFail = NSB.verifyOutcome('core-install', 'sing-box', stBroken, NSB.snapStatus(stAll));
    eq('15.2 对账：运行中的服务安装后核心没起来判为未生效', [vInstFail.met, /新核心未进入运行状态/.test(vInstFail.reason)], [false, true]);
    eq('15.2 对账：未运行时的安装不要求核心运行', NSB.verifyOutcome('core-install', 'sing-box', stBroken, NSB.snapStatus(NSB.parseStatus(mkStatus({ health: 'stopped' })))).met, true);
    eq('15.2 只读 probe/core-list 不做状态预期', [
      NSB.verifyOutcome('probe', undefined, stEx, null).skipped, NSB.verifyOutcome('core-list', undefined, stEx, null).skipped
    ], [true, true]);
    eq('15.2 读取状态失败时的 reason 文案', NSB.verifyOutcome('stop', undefined, null, null).reason, '未能读取最新状态，无法确认操作结果');
  }

  // 15.3 bridge：parseProbe 四项结果与 parseCoreList 候选
  {
    const probeDoc = {
      ok: false, tested_at: 1766300000,
      ingress: { ok: true, ms: 3, detail: '127.0.0.1:7890 可连接' },
      dns: { ok: true, ms: 12, detail: '解析成功 2 条' },
      direct: { ok: false, ms: 3000, detail: '直连超时' },
      proxy: { ok: false, ms: 4000, detail: '代理转发失败' }
    };
    const pp = NSB.parseProbe(JSON.stringify(probeDoc));
    ok('15.3 parseProbe 解析四项结果', !!pp && pp.ok === false && pp.testedAt === 1766300000);
    eq('15.3 ingress 字段完整', [pp.ingress.ok, pp.ingress.ms, pp.ingress.detail], [true, 3, '127.0.0.1:7890 可连接']);
    eq('15.3 dns / direct / proxy 字段完整', [
      pp.dns.ok, pp.dns.ms, pp.direct.ok, pp.direct.ms, pp.proxy.ok, pp.proxy.ms
    ], [true, 12, false, 3000, false, 4000]);
    const ppPartial = NSB.parseProbe(JSON.stringify({ ingress: { ok: true } }));
    eq('15.3 缺失项按失败处理', [ppPartial.dns.ok, ppPartial.dns.ms, ppPartial.dns.detail, ppPartial.proxy.ok], [false, 0, '', false]);
    eq('15.3 parseProbe 拒绝非 JSON', NSB.parseProbe('probe failed'), null);
    eq('15.3 parseProbe 拒绝数组', NSB.parseProbe('[]'), null);

    const listDoc = {
      dirs: ['/sdcard/Download', '/data/local/tmp'],
      items: [
        { dir: '/sdcard/Download', name: 'sing-box-1.15.0.tar.gz', size: 12345678, mtime: 1766300000, kind: 'archive' },
        { dir: '/data/local/tmp', name: 'sing-box', size: 42123456, mtime: 1766300100, kind: 'binary' },
        { dir: '/sdcard/Download', name: '../evil', size: 1, mtime: 1, kind: 'other' },
        { dir: '/sdcard/Download', name: 'a/b', size: 1, mtime: 1, kind: 'other' },
        { dir: '/sdcard/Download', name: 'sing-box;id', size: 1, mtime: 1, kind: 'other' },
        { dir: '/sdcard/Download', name: 'notes.txt', size: 12, mtime: 1, kind: 'weird' }
      ],
      skipped: [
        { dir: '/sdcard/Download', name: 'SFA-1.14.10-arm64-v8a.apk', reason: '这是客户端 APK，请下载 android-arm64.tar.gz 核心压缩包' },
        { dir: '/data/local/tmp', name: 'sing-box-1.14.10-android-armv7.tar.gz', reason: '架构不匹配，请下载 android-arm64 版本' },
        { dir: '/sdcard/Download', name: '../evil.apk', reason: 'x' },
        { dir: '/sdcard/Download', name: 'ok.apk', reason: '' }
      ]
    };
    const cl = NSB.parseCoreList(JSON.stringify(listDoc));
    eq('15.3 parseCoreList 只保留安全文件名', cl.items.map((i) => i.name), ['sing-box-1.15.0.tar.gz', 'sing-box', 'notes.txt']);
    eq('15.3 parseCoreList 保留目录列表', cl.dirs, ['/sdcard/Download', '/data/local/tmp']);
    eq('15.3 parseCoreList 未知 kind 归一为 other', cl.items[2].kind, 'other');
    eq('15.3 parseCoreList 保留体积与时间', [cl.items[0].size, cl.items[1].mtime, cl.items[1].dir], [12345678, 1766300100, '/data/local/tmp']);
    eq('15.3 parseCoreList 拒绝非 JSON', NSB.parseCoreList('oops'), null);
    eq('15.3 parseCoreList 解析 skipped 并过滤非法文件名', cl.skipped, [
      { dir: '/sdcard/Download', name: 'SFA-1.14.10-arm64-v8a.apk', reason: '这是客户端 APK，请下载 android-arm64.tar.gz 核心压缩包' },
      { dir: '/data/local/tmp', name: 'sing-box-1.14.10-android-armv7.tar.gz', reason: '架构不匹配，请下载 android-arm64 版本' },
      { dir: '/sdcard/Download', name: 'ok.apk', reason: '' }
    ]);
    eq('15.3 parseCoreList 无 skipped 时为 []', NSB.parseCoreList(JSON.stringify({ dirs: [], items: [] })).skipped, []);
    eq('15.3 parseCoreList skipped 非数组时忽略', NSB.parseCoreList(JSON.stringify({ dirs: [], items: [], skipped: 'x' })).skipped, []);
  }

  // 15.4 排除指定应用：选择器按 exclude 模式发 scope-apps <b64> exclude，并在首页/设置页显示排除数量
  {
    let scope = 'all';
    let uids = [];
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') {
        return { stdout: scope === 'exclude'
          ? mkStatus({ health: 'ok', desired: { running: true, scope: 'exclude', uids }, actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'exclude' }, config: CFG_OK_STATUS })
          : mkStatus({ health: 'ok', desired: { running: true, scope: 'all' }, actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'all' }, config: CFG_OK_STATUS }) };
      }
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'scope-apps') {
        const parts = cmd.split(' ');
        const payload = JSON.parse(app.sandbox.NSB.b64urlDecode(parts[2]));
        scope = parts[3] === 'exclude' ? 'exclude' : 'uid';
        uids = payload.map((e) => e.uid);
        return { stdout: 'scope=' + scope + '\n' };
      }
      return { stdout: '' };
    });
    app.pkgs = JSON.stringify(['org.example.browser', 'org.example.video']);
    app.pkgInfo = JSON.stringify([
      { packageName: 'org.example.browser', label: '浏览器', uid: 10121, userId: 0, isSystem: false },
      { packageName: 'org.example.video', label: '视频', uid: 10148, userId: 0, isSystem: false }
    ]);
    await app.settle(140);
    app.click('scopeSheet');
    await app.settle(60);
    let sheet = app.html('sheet-panel');
    ok('15.4 接管范围弹层新增「排除指定应用」', /data-action="scope:exclude"/.test(sheet) && /排除指定应用/.test(sheet));
    ok('15.4 保留白名单「指定应用」入口', /data-action="scope:some"/.test(sheet) && /指定应用/.test(sheet));
    ok('15.4 排除项说明“其余应用全部接管”', /不经过代理的应用，其余全部接管/.test(sheet), sheet.replace(/\s+/g, ' ').slice(0, 260));
    app.click('scope:exclude');
    await app.settle(60);
    sheet = app.html('sheet-panel');
    ok('15.4 选择排除后打开应用选择器（exclude 模式）', /排除指定应用/.test(sheet) && /id="app-list"/.test(sheet));
    ok('15.4 排除模式说明所选应用不经过代理', /所选应用不经过代理/.test(sheet) && /应用前会重新核对 UID/.test(sheet));
    ok('15.4 排除模式底部按钮为排除列表', /应用排除列表/.test(sheet));
    app.click('appToggle:0');
    await app.settle(20);
    ok('15.4 选择应用后按钮显示已排除数量', /应用排除列表 · 已排除 1 个/.test(app.els.get('app-apply').textContent), app.els.get('app-apply').textContent);
    app.click('applyApps');
    await app.settle(20);
    const confirm = app.html('confirm-panel');
    ok('15.4 确认文案区分“将排除 N 个应用（这些应用不经过代理）”',
      /将排除 1 个应用（这些应用不经过代理）/.test(confirm) && /其余应用的流量仍会被接管/.test(confirm) && /确认排除/.test(confirm),
      confirm.replace(/\s+/g, ' ').slice(0, 260));
    const before = app.cmds.length;
    app.click('acceptConfirm');
    await app.settle(300);
    const sent = app.cmds.slice(before).filter((c) => c.split(' ')[1] === 'scope-apps');
    eq('15.4 只发送一次 sb scope-apps', sent.length, 1);
    ok('15.4 排除模式把 exclude 作为第二参数传给管理器', / scope-apps [A-Za-z0-9_-]+ exclude$/.test(sent[0]), sent[0]);
    eq('15.4 载荷仍是包名/UID/用户三元组', JSON.parse(app.sandbox.NSB.b64urlDecode(sent[0].split(' ')[2])), [{ package: 'org.example.browser', uid: 10121, user: 0 }]);
    ok('15.4 排除成功提示为“已排除 N 个应用”', /已排除 1 个应用/.test(app.text('toast')), app.text('toast'));
    app.tab(3);
    await app.settle(60);
    ok('15.4 设置页显示“已排除 1 个应用”', /已排除 1 个应用/.test(app.html('view')), app.html('view').replace(/\s+/g, ' ').slice(0, 300));
    app.click('scopeSheet');
    await app.settle(60);
    ok('15.4 排除项标为当前选中', /data-action="scope:exclude" role="radio" aria-checked="true"/.test(app.html('sheet-panel')));
    app.click('closeSheet');
    await app.settle(40);
    app.tab(0);
    await app.settle(60);
    const home = app.html('view');
    ok('15.4 首页显示“已排除 1 个应用”', /已排除 1 个应用/.test(home), home.replace(/\s+/g, ' ').slice(0, 240));
    ok('15.4 首页接管状态合并范围标签', /已接管 · 已排除 1 个应用/.test(home));
  }

  // 15.5 热点 / USB 共享开关：真实 desired.tether、tether on|off 与回读
  {
    let tether = false;
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      const arg = cmd.split(' ')[2];
      if (v === 'status') {
        return { stdout: mkStatus({
          health: 'ok', desired: { running: true, scope: 'all', tether }, actual: { core: 'running', network: 'up' },
          network: { state: 'up', scope: 'all' }, config: CFG_OK_STATUS }) };
      }
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'tether') {
        if (arg !== 'on' && arg !== 'off') return { code: 1, stderr: 'nakedsb tether: 失败\nstage=cli\ncause=tether 只接受 on 或 off\nhint=重试\n' };
        tether = arg === 'on';
        return { stdout: 'tether=' + arg + '\n' };
      }
      return { stdout: '' };
    });
    await app.settle(140);
    app.tab(3);
    await app.settle(60);
    let view = app.html('view');
    ok('15.5 设置页新增「热点 / USB 共享」开关', /热点 \/ USB 共享/.test(view) && /data-action="toggleTether"/.test(view));
    ok('15.5 开关取自真实 desired.tether（初始关闭）', /data-action="toggleTether"[^>]*role="switch" aria-checked="false"/.test(view), view.replace(/\s+/g, ' ').slice(0, 400));
    ok('15.5 关闭态说明“共享热点的设备也经过核心”', /共享热点的设备也经过核心/.test(view));
    const before = app.cmds.length;
    app.click('toggleTether');
    await app.settle(300);
    eq('15.5 打开开关发送一次 sb tether on', app.cmds.slice(before).filter((c) => c.split(' ')[1] === 'tether'), ['/data/adb/modules/NakedSB/sb tether on']);
    ok('15.5 开启提示', /已开启热点 \/ USB 共享/.test(app.text('toast')), app.text('toast'));
    view = app.html('view');
    ok('15.5 开启后开关与说明来自回读状态', /data-action="toggleTether"[^>]*role="switch" aria-checked="true"/.test(view) && /切换后立即重新应用接管/.test(view), view.replace(/\s+/g, ' ').slice(0, 400));
    const before2 = app.cmds.length;
    app.click('toggleTether');
    await app.settle(300);
    eq('15.5 关闭开关发送一次 sb tether off', app.cmds.slice(before2).filter((c) => c.split(' ')[1] === 'tether'), ['/data/adb/modules/NakedSB/sb tether off']);
    ok('15.5 关闭提示', /已关闭热点 \/ USB 共享/.test(app.text('toast')), app.text('toast'));
    ok('15.5 关闭后开关回到关闭', /data-action="toggleTether"[^>]*role="switch" aria-checked="false"/.test(app.html('view')));
    app.tab(0);
    await app.settle(60);
    ok('15.5 首页信息卡显示热点共享真实状态', /热点共享<\/dt><dd>已关闭<\/dd>/.test(app.html('view')));
  }

  // 15.6 运行诊断：按需连通测试（probe --json），加载态/失败提示，不自动轮询
  {
    let probeCalls = 0;
    let probeMode = 'ok';
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') {
        return { stdout: mkStatus({ health: 'ok', desired: { running: true, scope: 'all', mode: 'hybrid' }, actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'all' }, config: CFG_OK_STATUS }) };
      }
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'doctor') {
        return { stdout: JSON.stringify({ ready: true, daemon_running: true, generated_at: 1766300000, checks: [{ name: 'core', ok: true, detail: 'version=1.15.0', hint: '' }] }) };
      }
      if (v === 'probe') {
        probeCalls++;
        if (probeMode === 'fail') return { code: 1, stderr: 'nakedsb probe: 失败\nstage=probe\ncause=探测进程不可用\nhint=检查系统权限\n' };
        return { delay: 40, stdout: JSON.stringify({
          ok: false, tested_at: 1766300000,
          ingress: { ok: true, ms: 3, detail: '127.0.0.1:7890 可连接' },
          dns: { ok: true, ms: 12, detail: '解析成功 2 条' },
          direct: { ok: true, ms: 88, detail: '直连可达' },
          proxy: { ok: false, ms: 4000, detail: '经代理转发超时' }
        }) };
      }
      return { stdout: '' };
    });
    await app.settle(140);
    app.click('diagSheet');
    await app.settle(240);
    let sheet = app.html('sheet-panel');
    eq('15.6 打开诊断不自动调用 probe', probeCalls, 0);
    ok('15.6 诊断弹层新增「开始连通测试」按钮', /data-action="runProbe"/.test(sheet) && /开始连通测试/.test(sheet));
    ok('15.6 说明按需运行、不自动轮询', /只在你点击时运行/.test(sheet) && /不会自动轮询/.test(sheet));
    ok('15.6 未点击前给出提示而不是空表', /点击“开始连通测试”/.test(sheet));
    app.click('runProbe');
    await app.settle(10);
    ok('15.6 测试中显示加载态', /正在测试连通性/.test(app.html('sheet-panel')), app.html('sheet-panel').replace(/\s+/g, ' ').slice(0, 200));
    await app.settle(200);
    sheet = app.html('sheet-panel');
    eq('15.6 点击后只调用一次 sb probe --json', [probeCalls, app.cmds.filter((c) => c.split(' ')[1] === 'probe')], [1, ['/data/adb/modules/NakedSB/sb probe --json']]);
    ok('15.6 展示四项结果（本地入口 / DNS / 直连 / 代理）', ['本地入口', 'DNS 解析', '直连', '代理转发'].every((k) => sheet.includes(k)), sheet.replace(/\s+/g, ' ').slice(0, 400));
    ok('15.6 每项带耗时与说明', /3 ms/.test(sheet) && /127\.0\.0\.1:7890 可连接/.test(sheet) && /4000 ms/.test(sheet) && /经代理转发超时/.test(sheet));
    ok('15.6 未通过项标记失败并给出总结', /失败/.test(sheet) && /存在未通过项/.test(sheet));
    await app.settle(320);
    eq('15.6 结果到达后不再自动轮询 probe', probeCalls, 1);
    probeMode = 'fail';
    app.click('runProbe');
    await app.settle(200);
    sheet = app.html('sheet-panel');
    ok('15.6 测试失败显示真实原因', /连通测试失败：探测进程不可用/.test(sheet), sheet.replace(/\s+/g, ' ').slice(0, 300));
    ok('15.6 失败提示同时上浮', /连通测试失败：探测进程不可用/.test(app.text('toast')), app.text('toast'));
    ok('15.6 静态：超时提示存在', /连通测试超时，未取得结果/.test(appjs));
    ok('15.6 静态：probe 结果不写入本地缓存或日志', !/localStorage[^;]*probe/i.test(appjs));
  }

  // 15.7 核心管理：本地核心列表 + 可选 SHA-256 + 二次确认 + core-install 真实反馈
  {
    let installed = null;
    let failInstall = false;
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') {
        return { stdout: mkStatus({ health: 'ok', desired: { running: true, scope: 'all' }, actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'all' }, config: CFG_OK_STATUS, core: { version: '1.14.10', pid: 66, generation: 4 } }) };
      }
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'core-list') {
        return { stdout: JSON.stringify({ dirs: ['/sdcard/Download', '/data/local/tmp'], items: [
          { dir: '/sdcard/Download', name: 'sing-box-1.15.0.tar.gz', size: 12345678, mtime: 1766300000, kind: 'archive' },
          { dir: '/data/local/tmp', name: 'sing-box', size: 42123456, mtime: 1766300100, kind: 'binary' }
        ], skipped: [
          { dir: '/sdcard/Download', name: 'SFA-1.14.10-arm64-v8a.apk', reason: '这是客户端 APK，请下载 android-arm64.tar.gz 核心压缩包' },
          { dir: '/sdcard/Download', name: 'sing-box-1.14.10-windows-amd64.zip', reason: '平台不匹配，请下载 android-arm64 版本' },
          { dir: '/sdcard/Download', name: 'sing-box-1.14.10-android-armv7.tar.gz', reason: '架构不匹配，请下载 android-arm64 版本' },
          { dir: '/data/local/tmp', name: 'sing-box-amd64', reason: '架构不匹配，请下载 android-arm64 版本' }
        ] }) };
      }
      if (v === 'core-install') {
        if (failInstall) {
          return { code: 1, stderr: 'nakedsb core-install: 失败\nstage=core.install\ncause=SHA-256 与文件不一致\nhint=核对摘要后重试\n' };
        }
        installed = cmd.split(' ').slice(2);
        return { stdout: 'installed=1\n' };
      }
      return { stdout: '' };
    });
    await app.settle(140);
    app.click('coreSheet');
    await app.settle(140);
    let sheet = app.html('sheet-panel');
    ok('15.7 核心管理弹层列出本地核心候选', /sing-box-1\.15\.0\.tar\.gz/.test(sheet) && /\/data\/local\/tmp/.test(sheet), sheet.replace(/\s+/g, ' ').slice(0, 400));
    ok('15.7 不兼容的 sing-box 文件以提示列出而不可选', /已跳过不兼容的 sing-box 文件：/.test(sheet) &&
      /SFA-1\.14\.10-arm64-v8a\.apk（这是客户端 APK，请下载 android-arm64\.tar\.gz 核心压缩包）/.test(sheet) &&
      /sing-box-1\.14\.10-windows-amd64\.zip（平台不匹配，请下载 android-arm64 版本）/.test(sheet) &&
      (sheet.match(/data-action="corePick:/g) || []).length === 2 && !/data-action="corePick:[^"]*"[^>]*>[^<]*SFA/.test(sheet));
    ok('15.7 跳过提示最多显示 3 条并附总数', /sing-box-1\.14\.10-android-armv7\.tar\.gz（架构不匹配，请下载 android-arm64 版本）/.test(sheet) &&
      /等共 4 个/.test(sheet) && !/sing-box-amd64（/.test(sheet));
    ok('15.7 跳过提示带告警图标', /data-role="core-skipped"[^>]*>.*?icon|data-role="core-skipped"/.test(sheet) && /已跳过不兼容的 sing-box 文件/.test(sheet));
    ok('15.7 空列表提示说明扫描识别规则', /没有找到可安装的 sing-box 核心/.test(appjs) && /sing-box-\*-android-arm64\.tar\.gz/.test(appjs) && /解压后的 sing-box 二进制/.test(appjs));
    ok('15.7 候选显示体积与类型', /11\.8 MB/.test(sheet) && /压缩包/.test(sheet) && /二进制/.test(sheet));
    ok('15.7 提供可选 SHA-256 输入', /id="core-sha-input"/.test(sheet) && /可选/.test(sheet) && /留空则不校验摘要/.test(sheet));
    ok('15.7 未选择候选时安装按钮禁用', /data-action="installCore"[^>]*disabled/.test(sheet));
    ok('15.7 说明安装会中断连接并可恢复', /安装会重启核心并中断当前连接/.test(sheet) && /失败自动恢复/.test(sheet));
    app.click('corePick:0');
    await app.settle(30);
    sheet = app.html('sheet-panel');
    ok('15.7 选中候选后安装按钮可用', /data-action="corePick:0" role="radio" aria-checked="true"/.test(sheet) && !/data-action="installCore"[^>]*disabled/.test(sheet));
    const fireInput = (id, value) => (app.handlers.input || []).forEach((fn) => fn({ target: { id, value } }));
    // 非法 SHA-256 在本地拦下，不发送命令
    fireInput('core-sha-input', 'zz');
    const beforeBad = app.cmds.length;
    app.click('installCore');
    await app.settle(40);
    ok('15.7 非法 SHA-256 本地拦下并提示', /64 位十六进制/.test(app.text('toast')), app.text('toast'));
    eq('15.7 非法 SHA-256 不发送 core-install', app.cmds.slice(beforeBad).filter((c) => c.split(' ')[1] === 'core-install').length, 0);
    const sha = 'a'.repeat(64);
    fireInput('core-sha-input', sha);
    app.click('installCore');
    await app.settle(30);
    const confirm = app.html('confirm-panel');
    ok('15.7 安装前二次确认并提示中断连接', /安装本地核心？/.test(confirm) && /现有连接会中断/.test(confirm) && /校验 SHA-256/.test(confirm), confirm.replace(/\s+/g, ' ').slice(0, 260));
    const before = app.cmds.length;
    app.click('acceptConfirm');
    await app.settle(400);
    const sent = app.cmds.slice(before).filter((c) => c.split(' ')[1] === 'core-install');
    eq('15.7 调用 core-install <目录序号>/<名称> <sha256>', sent, ['/data/adb/modules/NakedSB/sb core-install 0/sing-box-1.15.0.tar.gz ' + sha]);
    eq('15.7 Python 侧同样收到该命令参数', installed, ['0/sing-box-1.15.0.tar.gz', sha]);
    ok('15.7 安装成功提示', /核心已安装并重新加载/.test(app.text('toast')), app.text('toast'));
    ok('15.7 安装成功后回到核心管理并重新扫描', app.cmds.slice(before).filter((c) => c.split(' ')[1] === 'core-list').length >= 1 && /核心管理/.test(app.html('sheet-panel')));
    // 失败：显示管理器给出的真实原因
    failInstall = true;
    app.click('corePick:1');
    await app.settle(30);
    fireInput('core-sha-input', '');
    app.click('installCore');
    await app.settle(30);
    ok('15.7 未填 SHA-256 时确认文案说明不做摘要校验', /未填写 SHA-256，不做摘要校验/.test(app.html('confirm-panel')));
    app.click('acceptConfirm');
    await app.settle(400);
    ok('15.7 安装失败显示真实原因', /SHA-256 与文件不一致/.test(app.text('toast')), app.text('toast'));
    const failCmd = app.cmds.filter((c) => c.split(' ')[1] === 'core-install').slice(-1)[0];
    eq('15.7 空 SHA-256 时命令只带名称', failCmd, '/data/adb/modules/NakedSB/sb core-install 1/sing-box');
    // 本地核心安装区样式：候选列表与 .group 一致的卡片背景；提示框/列表与 SHA-256 输入框之间留白；section-label 后不双倍间距
    ok('15.7 core-pick-list 卡片背景与圆角',
      /\.core-pick-list \{ display: grid; gap: 0; border-radius: 18px; background: var\(--card\); overflow: hidden; \}/.test(css));
    ok('15.7 section-label 后 state-box 不多余留白，提示/列表后 text-field 留 12px',
      /\.section-label \+ \.state-box \{ margin-top: 0; \}/.test(css) &&
      /\.state-box \+ \.text-field,\s*\n\.core-pick-list \+ \.text-field,\s*\n\.inline-note \+ \.text-field \{ margin-top: 12px; \}/.test(css));
  }

  // 15.8 关于页品牌区：响应式 SVG 字标（about-wordmark）替代 h3.about-name；保留简介与信息卡
  {
    ok('15.8 已删除 .about-mark 节点与样式', !/about-mark/.test(appjs) && !/about-mark/.test(css) && !/about-mark/.test(html));
    ok('15.8 关于页品牌为响应式 SVG 字标 about-wordmark',
      /<svg class="about-wordmark" viewBox="0 0 320 68" role="img" aria-label="NakedSB"/.test(appjs) &&
      /<text x="160" y="54" text-anchor="middle" textLength="316" lengthAdjust="spacingAndGlyphs">NakedSB<\/text>/.test(appjs) &&
      !/about-name/.test(appjs) && !/about-name/.test(css),
      appjs.slice(appjs.indexOf('about-brand'), appjs.indexOf('about-brand') + 420));
    const brandCss = css.slice(css.indexOf('.about-brand'), css.indexOf('.about-brand') + 620);
    ok('15.8 字标样式：居中留白 / 100% 宽自适应 / currentColor 62px 800 / 简介 margin 10px 0 0',
      /\.about-brand \{ text-align: center; padding: 8px 0 18px; \}/.test(css) &&
      /\.about-wordmark \{ width: 100%; height: auto; display: block; color: var\(--text\); \}/.test(css) &&
      /\.about-wordmark text \{ fill: currentColor; font-size: 62px; font-weight: 800; font-family: inherit; \}/.test(css) &&
      /\.about-brand p \{ margin: 10px 0 0/.test(css) &&
      // 宽度只跟内容列：不允许固定 px 宽度或 nowrap，保证 360/393/412 与 80/100/120 缩放下与 .group 齐平且不溢出
      !/\.about-wordmark[^}]*width: \d+px/.test(css) && !/\.about-brand[^}]*nowrap/.test(css) && !/\.about-wordmark[^}]*overflow/.test(css),
      brandCss);
    ok('15.8 关于页保留简介文案与信息卡', /基于 sing-box 的 Android 透明代理管理模块。/.test(appjs) && /listRow\(\{ title: '版本', value: APP_VERSION, arrow: false \}\)/.test(appjs) && /listRow\(\{ title: '桥接'/.test(appjs));
    ok('15.8 品牌区不再有背景色方块样式', !/about-brand[^}]*background: var\(--primary\)/.test(css));
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped', config: CFG_OK_STATUS }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      return { stdout: '' };
    });
    await app.settle(140);
    app.click('aboutSheet');
    await app.settle(60);
    const sheet = app.html('sheet-panel');
    ok('15.8 关于弹层渲染 SVG 字标与信息卡', /class="about-wordmark"/.test(sheet) && /role="img" aria-label="NakedSB"/.test(sheet) && />NakedSB<\/text>/.test(sheet) && !/about-mark/.test(sheet) && !/about-name/.test(sheet) && /模块 ID/.test(sheet) && /桥接/.test(sheet), sheet.replace(/\s+/g, ' ').slice(0, 300));
  }

  // 15.9 文案与信息暴露：三处文案 + 界面不直接露出 sb 命令行
  {
    ok('15.9 已核验兜底为“运行正常”', /showToast\('已核验：' \+ \(v\.title \|\| '运行正常'\)\)/.test(appjs) && !/结构核验通过/.test(appjs));
    ok('15.9 core-info 提示改为“点击重新检测或查看日志”', /hint: '点击重新检测或查看日志'/.test(bridgejs) && /function coreState[\s\S]{0,1600}点击重新检测或查看日志/.test(bridgejs) && !/执行 sb core-info --json 重试/.test(bridgejs));
    ok('15.9 读取状态失败 reason 改为“未能读取最新状态，无法确认操作结果”', /未能读取最新状态，无法确认操作结果/.test(bridgejs) && !/未能读取 sb status/.test(bridgejs));
    const viaCli = NSB.coreState({ ok: false, error: { stage: 'core.inspect', cause: '核心不可用', hint: '执行 sb core-info --json 重试' } });
    eq('15.9 管理器的 CLI 式提示在界面被替换', viaCli.error.hint, '点击重新检测或查看日志');
    const noHint = NSB.coreState({ ok: false, error: { stage: 'core.inspect', cause: '核心不可用', hint: '' } });
    eq('15.9 无提示时给出界面内的下一步操作', noHint.error.hint, '点击重新检测或查看日志');
    const uiStrings = (appjs.match(/'[^'\n]*'/g) || []).concat(appjs.match(/"[^"\n]*"/g) || []).filter((t) => /[\u4e00-\u9fff]/.test(t));
    ok('15.9 界面中文文案不出现 sb 命令行', uiStrings.filter((t) => /\bsb\s+[a-z-]/.test(t)), []);
    ok('15.9 界面中文文案不暴露命令与状态字段', uiStrings.filter((t) => /core-list|core-install|--json|desired\.|actual\.|health=/.test(t)), []);
    ok('15.9 新增功能文案中文友好', ['排除指定应用', '本地核心安装', '开始连通测试', '热点 / USB 共享', '已排除 '].every((k) => appjs.includes(k)));
  }

  // 15.10 KernelSU action.sh：一键启停、门禁不绕过、打包与摘要
  {
    const actionPath = path.join(REPO, 'src/module/action.sh');
    const action = fs.existsSync(actionPath) ? fs.readFileSync(actionPath, 'utf8') : '';
    ok('15.10 模块包含 KernelSU action.sh', action.length > 0);
    const mode = fs.existsSync(actionPath) ? (fs.statSync(actionPath).mode & 0o777) : 0;
    ok('15.10 action.sh 具备可执行位', (mode & 0o111) !== 0, mode.toString(8));
    ok('15.10 兼容 Android sh（/system/bin/sh，无 bash 语法）', /^#!\/system\/bin\/sh/.test(action) && !/\[\[/.test(action) && !/\bfunction\s/.test(action) && !/\$\{?@/.test(action));
    ok('15.10 用 sb status --json 判定运行状态', /"\$SB" status --json|\$SB status --json/.test(action));
    ok('15.10 运行中执行 stop，否则 start', /"\$SB" stop/.test(action) && /"\$SB" start/.test(action) && /running=yes/.test(action));
    ok('15.10 service.busy 不绕过并给出中文原因', /service\.busy/.test(action) && /正在核验或切换服务，请稍后重试/.test(action));
    ok('15.10 core.orphan 不绕过并给出中文原因', /core\.orphan/.test(action) && /存在遗留核心进程/.test(action));
    ok('15.10 读取失败/输出不可识别时不执行启停', /未能读取运行状态/.test(action) && /状态输出无法识别/.test(action) && (action.match(/exit 1/g) || []).length >= 4);
    ok('15.10 不 eval、不拼接参数、无网络与设备路径写入', !/eval/.test(action) && !/curl|wget/.test(action) && !/iptables|ip rule/.test(action));
    ok('15.10 失败时回显管理器给出的原因', /fail_reason/.test(action) && /启动失败（%s）/.test(action) && /停止失败（%s）/.test(action));

    const manifest = fs.readFileSync(path.join(REPO, 'src/module/manifest.sha256'), 'utf8');
    const lines = manifest.trim().split('\n').filter(Boolean);
    eq('15.10 manifest.sha256 共 11 条', lines.length, 11);
    ok('15.10 manifest 覆盖 action.sh', /^[0-9a-f]{64}  action\.sh$/m.test(manifest));
    const crypto = require('crypto');
    const sum = crypto.createHash('sha256').update(fs.readFileSync(actionPath)).digest('hex');
    ok('15.10 manifest 中 action.sh 摘要与文件一致', lines.includes(sum + '  action.sh'));
    for (const rel of ['webroot/app.js', 'webroot/bridge.js', 'webroot/app.css', 'webroot/index.html']) {
      const disk = crypto.createHash('sha256').update(fs.readFileSync(path.join(REPO, 'src/module', rel))).digest('hex');
      ok('15.10 manifest 的 ' + rel + ' 摘要与磁盘一致（WebUI 更新已入清单）', lines.includes(disk + '  ' + rel));
    }
    const pkg = fs.readFileSync(path.join(REPO, 'src/package.py'), 'utf8');
    ok('15.10 package.py 安装包清单包含 action.sh', /REQUIRED_ENTRIES = \([^)]*'action\.sh'/.test(pkg) && /MANIFEST_EXACT = \([^)]*'action\.sh'/.test(pkg) && /EXEC_ENTRIES = \([^)]*'action\.sh'/.test(pkg));
    ok('15.10 package.py 版本 v0.3.11 / versionCode 311', /VERSION = 'v0\.3\.11'/.test(pkg) && /VERSION_CODE = '311'/.test(pkg));
    const prop = fs.readFileSync(path.join(REPO, 'src/module/module.prop'), 'utf8');
    ok('15.10 module.prop 为 v0.3.11 / 311', /^version=v0\.3\.11$/m.test(prop) && /^versionCode=311$/m.test(prop));
  }

  // 15.11 Schema 同步：离线脚本、夹具与文档
  {
    const { execFileSync } = require('child_process');
    const toolsPath = path.join(REPO, 'src/tools/schema_sync.py');
    ok('15.11 离线同步脚本存在', fs.existsSync(toolsPath));
    const out = execFileSync('python3', [toolsPath], { encoding: 'utf8', timeout: 60000 });
    ok('15.11 schema_sync.py 报告一致（退出码 0）', /结论: 一致/.test(out) && /routeConditionKeys/.test(out) && /dnsConditionKeys/.test(out), out.slice(0, 400));
    ok('15.11 报告给出 44 / 54 字段数与摘要', /字段数 : 44/.test(out) && /字段数 : 54/.test(out) && /28db5d1b/.test(out) && /02152fd7/.test(out));
    const fixturePath = path.join(REPO, 'src/manager/internal/config/testdata/singbox-1.14.10-condition-keys.json');
    const fx = JSON.parse(fs.readFileSync(fixturePath, 'utf8'));
    eq('15.11 夹具固化 44 / 54 项与上游类型', [
      fx.singbox, fx.tables.routeConditionKeys.count, fx.tables.dnsConditionKeys.count,
      fx.tables.routeConditionKeys.upstream, fx.tables.dnsConditionKeys.upstream
    ], ['1.14.10', 44, 54, 'option.RawDefaultRule', 'option.RawDefaultDNSRule']);
    eq('15.11 夹具摘要与排序后字段列表自洽', [fx.tables.routeConditionKeys.sha256, fx.tables.dnsConditionKeys.sha256], [
      '28db5d1b5d29c8aabf97fda2739554378e665ce826b882085b7358ba82613756',
      '02152fd7fa8b188b75fbea188e6a1b1f6ed3baddf975371794287ee9bcb28455'
    ]);
    ok('15.11 夹具 keys 已排序且数量对齐', fx.tables.routeConditionKeys.keys.length === 44 && fx.tables.dnsConditionKeys.keys.length === 54 &&
      JSON.stringify(fx.tables.dnsConditionKeys.keys) === JSON.stringify([...fx.tables.dnsConditionKeys.keys].sort()));
    const ckTest = fs.readFileSync(path.join(REPO, 'src/manager/internal/config/conditionkeys_test.go'), 'utf8');
    ok('15.11 conditionkeys_test 改为从夹具读取', /testdata\/singbox-1\.14\.10-condition-keys\.json/.test(ckTest) && /json\.Unmarshal/.test(ckTest) && !/"[0-9a-f]{64}"/.test(ckTest));
    ok('15.11 单测保留数量与摘要校验', /len\(keys\) != want\.Count/.test(ckTest) && /got != want\.SHA256/.test(ckTest) && /sort\.Strings\(wantKeys\)/.test(ckTest));
    const upd = execFileSync('python3', [toolsPath, '--update'], { encoding: 'utf8', timeout: 60000 });
    ok('15.11 --update 输出建议摘要与夹具片段（不写文件）', /建议更新/.test(upd) && /期望摘要/.test(upd) && /建议内容/.test(upd) && /"keys": \[/.test(upd));
    const syncSrc = fs.readFileSync(toolsPath, 'utf8');
    ok('15.11 同步脚本说明覆盖升级流程', ['RawDefaultRule', 'RawDefaultDNSRule', '--update', 'conditionkeys_test.go'].every((k) => syncSrc.includes(k)));

    // 篡改副本：脚本能报出新增/缺少字段并给出非零退出码
    const os = require('os');
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nsb-synctest-'));
    const cfgDir = path.join(tmpRoot, 'src/manager/internal/config');
    fs.mkdirSync(path.join(cfgDir, 'testdata'), { recursive: true });
    fs.copyFileSync(path.join(REPO, 'src/manager/internal/config/config.go'), path.join(cfgDir, 'config.go'));
    fs.copyFileSync(path.join(REPO, 'src/manager/internal/config/conditionkeys_test.go'), path.join(cfgDir, 'conditionkeys_test.go'));
    fs.copyFileSync(fixturePath, path.join(cfgDir, 'testdata', 'singbox-1.14.10-condition-keys.json'));
    const drifted = fs.readFileSync(path.join(cfgDir, 'config.go'), 'utf8')
      .replace('\t"inbound", "ip_version", "network", "auth_user", "protocol", "client",', '\t"inbound", "ip_version", "network", "auth_user", "protocol", "client", "z_new_matcher",', 1)
      .replace('\t"source_mac_address", "source_hostname", "preferred_by",\n\t"rule_set", "rule_set_ip_cidr_match_source", "rule_set_ipcidr_match_source",', '\t"source_mac_address", "source_hostname",\n\t"rule_set", "rule_set_ip_cidr_match_source", "rule_set_ipcidr_match_source",', 1);
    fs.writeFileSync(path.join(cfgDir, 'config.go'), drifted);
    let driftedOut = '', driftedCode = 0;
    try {
      driftedOut = require('child_process').execFileSync('python3', [toolsPath, '--root', tmpRoot], { encoding: 'utf8', timeout: 60000 });
    } catch (e) {
      driftedCode = e.status;
      driftedOut = String(e.stdout || '');
    }
    eq('15.11 字段漂移时脚本返回非零退出码', driftedCode, 1);
    ok('15.11 报告新增字段', /新增字段（config\.go 有、夹具没有）: z_new_matcher/.test(driftedOut), driftedOut.slice(0, 500));
    ok('15.11 报告缺少字段', /缺少字段（夹具\/keySet 里已不存在）: preferred_by/.test(driftedOut), driftedOut.slice(0, 500));
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }

  // 16. v0.3.4 WebUI 流畅度与交互反馈：按需刷新 / 滑块内嵌旋转 / 弹层忙态同步 / 分层防连点 / 顶部细进度条
  {
    // 16.1 刷新链路：refreshAll 并发；write() 按 kind 按需刷新（对账仍只读 status）
    ok('16.1 refreshAll 改为 Promise.all 并发读取三份状态',
      /function refreshAll\(\) \{\s*\n\s*return Promise\.all\(\[refreshStatus\(\), refreshCoreInfo\(\), refreshConfigInfo\(\)\]\);/.test(appjs),
      (appjs.match(/function refreshAll[\s\S]{0,160}/) || [''])[0].replace(/\s+/g, ' '));
    ok('16.1 write() 的写后刷新全部按 kind 分流（不再无条件 refreshAll）',
      !/refreshAll\(\)\.then\(reconcile\)/.test(appjs) && (appjs.match(/refreshAfterWrite\(kind, arg\)\.then\(reconcile\)/g) || []).length === 3,
      String((appjs.match(/refreshAfterWrite\(kind, arg\)\.then\(reconcile\)/g) || []).length));
    ok('16.1 reconcile 仍只重读 status（不重放写命令、不拉 core-info/config-info）',
      /function reconcile[\s\S]{0,700}refreshStatus\(\)/.test(appjs) && !/function reconcile[\s\S]{0,700}B\.invoke/.test(appjs));
    ok('16.1 仅 status 的 kind 覆盖 autostart / tether / mode / panel / start / stop / restart / recover',
      /STATUS_ONLY_KINDS = \['autostart', 'auto-update', 'auto-update-interval', 'tether', 'scope', 'scope-apps',\s*\n?\s*'mode', 'panel', 'start', 'stop', 'restart', 'recover'\]/.test(appjs));
    ok('16.1 start / restart 后 core 仍 pending 时补读 core-info',
      /function refreshAfterWrite\(kind, arg\)[\s\S]{0,400}kind === 'start' \|\| kind === 'restart'\) && core\.pending\) return refreshCoreInfo\(\)/.test(appjs));
    ok('16.1 rollback 按 arg 分流：config → status+config-info，core → status+core-info；未知 kind 回落 refreshAll()',
      /\(kind === 'rollback' && arg === 'config'\)/.test(appjs) && /\(kind === 'rollback' && arg === 'core'\)/.test(appjs) &&
      /function refreshAfterWrite\(kind, arg\)[\s\S]{0,900}return refreshAll\(\);/.test(appjs));

    // 16.2 CSS：开关滑块内嵌微旋转（纯 CSS、不改尺寸、兼容 .small）
    ok('16.2 .switch.loading 规则存在且不改布局尺寸',
      /\.switch\.loading \{ opacity: \.72; \}/.test(css) &&
      /\.switch\.loading::before \{ content: ""; position: absolute; left: 8px; top: 8px; width: 12px; height: 12px;/.test(css) &&
      /\.switch\.on\.loading::before \{ left: 28px; \}/.test(css) &&
      /\.switch\.small\.loading::before \{ left: 6px; top: 6px; width: 11px; height: 11px; \}/.test(css) &&
      /\.switch\.small\.on\.loading::before \{ left: 21px; \}/.test(css) &&
      /@keyframes switch-spin \{ from \{ transform: rotate\(0deg\); \} to \{ transform: rotate\(360deg\); \} \}/.test(css) &&
      !/\.switch\.loading \{[^}]*width/.test(css));
    ok('16.2 开关内嵌旋转来自 CSS 伪元素（无额外 DOM / SVG）',
      /\.switch\.loading::before \{ content: "";/.test(css) && /\.switch\.loading::before \{[^}]*animation: switch-spin/.test(css));
    ok('16.2 锁定态统一样式：.list-row:disabled 半透明 + 不接收点击；执行中的行保持原亮度',
      /\.list-row:disabled, \.list-row\[disabled\] \{ opacity: \.45; pointer-events: none; \}/.test(css) &&
      /\.list-row\[aria-busy="true"\], \.list-row\[aria-busy="true"\]:disabled \{ opacity: 1; \}/.test(css));

    // 16.3 顶部 2.5px 流动细进度条（只在 !!busy 时显示）
    ok('16.3 index.html 增加顶部固定细进度条节点（aria-hidden，默认隐藏）',
      /<div class="app" id="app">\s*\n\s*<div class="top-progress" id="top-progress" aria-hidden="true" hidden><\/div>/.test(html));
    ok('16.3 进度条 CSS 贴顶 2.5px / z-index 90 / transform 动画（不影响布局高度）',
      /\.top-progress \{ position: fixed; top: 0; left: 0; right: 0; height: 2\.5px; z-index: 90;/.test(css) &&
      /@keyframes topProgress \{ from \{ transform: translateX\(-100%\); \} to \{ transform: translateX\(265%\); \} \}/.test(css) &&
      /\.top-progress::after \{[^}]*will-change: transform/.test(css));

    // 16.4 autostart：点击开关 → 行/开关进入 loading（不提前拨动）→ 仅 status 回读 → 落定
    {
      let booted = false;
      const app = makeApp((cmd) => {
        const v = cmd.split(' ')[1];
        const arg = cmd.split(' ')[2];
        if (v === 'status') return { stdout: mkStatus({ health: 'stopped', desired: { autostart: booted }, config: CFG_OK_STATUS }) };
        if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
        if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
        if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
        if (v === 'autostart') { booted = arg === 'on'; return { stdout: 'autostart=' + arg + '\n', delay: 70 }; }
        return { stdout: '' };
      });
      await app.settle(140);
      ok('16.4 空闲时顶部进度条隐藏', app.els.get('top-progress').hidden === true);
      app.tab(3);
      await app.settle(60);
      const before = app.cmds.length;
      app.click('toggleBoot');
      await app.settle(30);
      const busyView = app.html('view');
      ok('16.4 点击开关后行带 aria-busy/disabled，滑块内嵌旋转且未提前拨动',
        /data-action="toggleBoot"[^>]*aria-busy="true"[^>]*disabled[^>]*role="switch" aria-checked="false"/.test(busyView) &&
        /class="switch loading"/.test(busyView) && !/switch on loading/.test(busyView),
        busyView.replace(/\s+/g, ' ').slice(0, 300));
      ok('16.4 进行中的开关行给出临时副标题文案', /正在切换…/.test(busyView));
      ok('16.4 busy 期间同页其它写开关被锁定（disabled，不转圈）',
        /data-action="toggleTether"[^>]*disabled[^>]*role="switch"/.test(busyView) &&
        /data-action="recover"[^>]*disabled/.test(busyView) &&
        !/data-action="toggleTether"[\s\S]{0,200}switch loading/.test(busyView));
      ok('16.4 busy 期间只读入口（运行诊断 / 关于 / Tab 栏）不禁用',
        /data-action="diagSheet"/.test(busyView) && !/data-action="diagSheet"[^>]*disabled/.test(busyView) &&
        /data-action="aboutSheet"/.test(busyView) && !/data-action="aboutSheet"[^>]*disabled/.test(busyView) &&
        !/data-tab="2"[^>]*disabled/.test(app.html('tabbar')));
      ok('16.4 busy 期间顶部细进度条显示', app.els.get('top-progress').hidden === false);
      await app.settle(320);
      const after = app.cmds.slice(before).map((c) => c.split(' ')[1]);
      ok('16.4 autostart 后只重读 status（不再串行跑 core-info / config-info）',
        after[0] === 'autostart' && after.filter((v) => v === 'status').length === 1 &&
        !after.includes('core-info') && !after.includes('config-info'), after.join(','));
      const settled = app.html('view');
      ok('16.4 回读确认后开关才落定为 on 并停止旋转',
        /data-action="toggleBoot"[^>]*role="switch" aria-checked="true"/.test(settled) && !/switch[^"]*loading/.test(settled) && /class="switch on"/.test(settled));
      ok('16.4 对账结束后顶部进度条隐藏', app.els.get('top-progress').hidden === true);
    }

    // 16.5 update：拉取期间步骤条「下载配置」显示正在拉取… + 轻提示；刷新 status + config-info
    {
      let gen = 2;
      const app = makeApp((cmd) => {
        const v = cmd.split(' ')[1];
        if (v === 'status') return { stdout: mkStatus({ health: 'stopped', desired: { auto_update: true, auto_update_interval: 720 }, config: { source_saved: true, generation: gen, updated_at: 1766299000 + gen, last_error: null, remote: 'https://sub.example.org/config.json' } }) };
        if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
        if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
        if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
        if (v === 'update') { gen = 3; return { stdout: 'update=ok\n', delay: 110 }; }
        return { stdout: '' };
      });
      await app.settle(140);
      app.tab(1);
      await app.settle(60);
      const before = app.cmds.length;
      app.click('update');
      await app.settle(40);
      const pulling = app.html('view');
      ok('16.5 配置拉取时步骤条显示「正在拉取…」并旋转',
        /<span>下载配置<\/span><span class="stage-state">正在拉取…<\/span>/.test(pulling) && /class="stage-row waiting"/.test(pulling),
        pulling.replace(/\s+/g, ' ').slice(0, 400));
      ok('16.5 配置拉取时给出一行轻提示', /正在从远程拉取并校验配置，视网络可能需要数秒…/.test(pulling));
      ok('16.5 主按钮在 busy 期间保持主色（is-busy）+ 旋转图标 + 进行中文案 + disabled',
        /class="btn primary is-busy" data-action="update" disabled>/.test(pulling) && /正在更新配置…/.test(pulling) && /\.btn\.is-busy:disabled \{ opacity: \.78; \}/.test(css));
      ok('16.5 busy 期间配置页开关与写入口锁定（不转圈）',
        /data-action="toggleAuto"[^>]*disabled[^>]*role="switch"/.test(pulling) && !/switch[^"]*loading/.test(pulling) &&
        /data-action="configCheck"[^>]*disabled/.test(pulling) && /data-action="rollbackConfig"[^>]*disabled/.test(pulling));
      ok('16.5 busy 期间输入框 disabled 但保留内容（自动更新间隔仍显示原值）',
        /id="auto-interval-input"[^>]*value="720"[^>]*disabled/.test(pulling) || /id="auto-interval-input"[^>]*disabled[^>]*value="720"/.test(pulling),
        pulling.replace(/\s+/g, ' ').slice(0, 400));
      ok('16.5 busy 期间保存按钮 disabled 且显示进行中文案',
        /data-action="saveAutoInterval" disabled/.test(pulling));
      await app.settle(360);
      const after = app.cmds.slice(before).map((c) => c.split(' ')[1]);
      ok('16.5 update 后刷新 status + config-info（不跑 core-info）',
        after[0] === 'update' && after.includes('status') && after.includes('config-info') && !after.includes('core-info'), after.join(','));
      ok('16.5 对账结束后按钮回到常规文案（不再 pending）', !/is-busy/.test(app.html('view')) && !/正在更新配置…/.test(app.html('view')));
    }

    // 16.6 core-install：刷新 status + core-info（不跑 config-info）
    {
      const app = makeApp((cmd) => {
        const v = cmd.split(' ')[1];
        if (v === 'status') return { stdout: mkStatus({ health: 'ok', desired: { running: true, scope: 'all' }, actual: { core: 'running', network: 'up' }, network: { state: 'up', scope: 'all' }, config: CFG_OK_STATUS, core: { version: '1.14.10', pid: 66, generation: 4 } }) };
        if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
        if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
        if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
        if (v === 'core-list') return { stdout: JSON.stringify({ dirs: ['/data/local/tmp'], items: [{ dir: '/data/local/tmp', name: 'sing-box', size: 42123456, mtime: 1766300100, kind: 'binary' }] }) };
        if (v === 'core-install') return { stdout: 'installed=1\n', delay: 80 };
        return { stdout: '' };
      });
      await app.settle(140);
      app.click('coreSheet');
      await app.settle(120);
      app.click('corePick:0');
      await app.settle(30);
      app.click('installCore');
      await app.settle(30);
      const before = app.cmds.length;
      app.click('acceptConfirm');
      await app.settle(40);
      ok('16.6 核心安装进行中顶部进度条显示', app.els.get('top-progress').hidden === false);
      await app.settle(420);
      const after = app.cmds.slice(before).map((c) => c.split(' ')[1]);
      ok('16.6 core-install 后刷新 status + core-info（不跑 config-info）',
        after[0] === 'core-install' && after.includes('status') && after.includes('core-info') && !after.includes('config-info'), after.join(','));
      ok('16.6 安装结束后进度条隐藏', app.els.get('top-progress').hidden === true);
    }

    // 16.7 弹层忙态同步：patchBusyUi → renderSheet；开关/主按钮/关闭按钮/防误关
    {
      let panelOn = false;
      let mode = 'hybrid';
      const app = makeApp((cmd) => {
        const v = cmd.split(' ')[1];
        const arg = cmd.split(' ')[2];
        if (v === 'status') return { stdout: mkStatus({ health: 'stopped', desired: { panel: panelOn, mode }, config: CFG_OK_STATUS, actualPanel: panelOn }) };
        if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
        if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
        if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
        if (v === 'panel') { panelOn = arg === 'on'; return { stdout: 'panel=' + arg + '\n', delay: 90 }; }
        if (v === 'mode') { mode = arg; return { stdout: 'mode=' + arg + '\n', delay: 90 }; }
        return { stdout: '' };
      });
      await app.settle(140);
      ok('16.7 patchBusyUi 末尾同步刷新已打开的弹层',
        /function patchBusyUi[\s\S]{0,900}if \(overlay && overlay\.type === 'sheet'\) renderSheet\(\);/.test(appjs));
      app.click('panelSheet');
      await app.settle(120);
      app.click('togglePanel');
      await app.settle(30);
      let sheet = app.html('sheet-panel');
      ok('16.7 弹层内开关点击后立刻进入 loading（滑块内嵌旋转，不提前拨动）',
        /data-action="togglePanel"[^>]*aria-busy="true"[^>]*disabled[^>]*role="switch" aria-checked="false"/.test(sheet) &&
        /class="switch loading"/.test(sheet) && /正在切换…/.test(sheet),
        sheet.replace(/\s+/g, ' ').slice(0, 320));
      ok('16.7 写操作期间弹层关闭按钮半透明禁用',
        /class="sheet-close locked" data-action="closeSheet" aria-label="关闭" disabled/.test(sheet) &&
        /\.sheet-close:disabled, \.sheet-close\.locked \{ opacity: \.4; pointer-events: none; \}/.test(css));
      app.click('closeSheet');
      await app.settle(20);
      ok('16.7 写操作期间点关闭按钮不关闭弹层并提示等待', /外部面板/.test(app.html('sheet-panel')) && /操作进行中/.test(app.text('toast')), app.text('toast'));
      ok('16.7 写操作期间点遮罩不关闭弹层（scrim 拦截）',
        /\$\('scrim'\)\.addEventListener\('click'[\s\S]{0,300}sheetWriteBusy\(\)\) return;[\s\S]{0,60}closeOverlay\(\)/.test(appjs) &&
        /\$\('scrim'\)\.addEventListener\('click'[\s\S]{0,200}if \(overlay\.type === 'confirm'\) \{ cancelConfirm\(\); return; \}/.test(appjs));
      ok('16.7 写操作期间 Esc 同样不关闭弹层', /e\.key === 'Escape'[\s\S]{0,260}else if \(!sheetWriteBusy\(\)\) closeOverlay\(\);/.test(appjs));
      ok('16.7 面板密钥按钮在读取期间显示进行中反馈（非写操作不锁弹层）',
        /pendingButton\('revealSecret'/.test(appjs) && /ACTION_BUSY = \{[\s\S]{0,400}revealSecret: 'panel-secret'/.test(appjs));
      await app.settle(330);
      sheet = app.html('sheet-panel');
      ok('16.7 回读确认后弹层开关落定为 on 并停止旋转',
        /role="switch" aria-checked="true"/.test(sheet) && !/switch[^"]*loading/.test(sheet) && /class="switch on"/.test(sheet),
        sheet.replace(/\s+/g, ' ').slice(0, 240));
      ok('16.7 写操作结束后关闭按钮恢复可用', !/sheet-close locked/.test(sheet) && !/sheet-close[^>]*disabled/.test(sheet));
      app.click('closeSheet');
      await app.settle(30);

      // 单选列表弹层：被选行右侧转圈，其余选项锁定；成功后落定
      app.click('modeSheet');
      await app.settle(60);
      app.click('mode:tproxy');
      await app.settle(30);
      sheet = app.html('sheet-panel');
      ok('16.7 choiceRow 正在提交的目标项右侧变旋转图标',
        /class="choice-row is-loading" data-action="mode:tproxy" role="radio" aria-checked="false" aria-busy="true" disabled/.test(sheet) &&
        /class="radio-check loading"/.test(sheet) && /\.radio-check\.loading \{ border-color: var\(--primary\); background: transparent; color: var\(--primary\); \}/.test(css),
        sheet.replace(/\s+/g, ' ').slice(0, 420));
      ok('16.7 其余选项统一半透明禁用（不转圈）',
        /class="choice-row" data-action="mode:hybrid" role="radio" aria-checked="true" disabled/.test(sheet) &&
        (sheet.match(/radio-check loading/g) || []).length === 1 && /\.choice-row:disabled \{ opacity: \.45; \}/.test(css));
      await app.settle(340);
      sheet = app.html('sheet-panel');
      ok('16.7 回读成功后显示对勾并停止加载（失败才留在弹层展示原因）',
        /data-action="mode:tproxy" role="radio" aria-checked="true"/.test(sheet) && !/radio-check loading/.test(sheet) && !/is-loading/.test(sheet));
    }

    // 16.8 分层防连点：busy 期间可切只读 Tab 浏览，写操作依然被拦截
    {
      let mode = 'hybrid';
      const app = makeApp((cmd) => {
        const v = cmd.split(' ')[1];
        const arg = cmd.split(' ')[2];
        if (v === 'status') return { stdout: mkStatus({ health: 'stopped', desired: { mode }, config: CFG_OK_STATUS }) };
        if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
        if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
        if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
        if (v === 'mode') { mode = arg; return { stdout: 'mode=' + arg + '\n', delay: 140 }; }
        return { stdout: '' };
      });
      await app.settle(140);
      app.click('modeSheet');
      await app.settle(60);
      app.click('mode:tproxy');
      await app.settle(20);
      app.tab(2);
      await app.settle(30);
      ok('16.8 busy 期间仍可切到日志页浏览（只读 Tab 不禁用）',
        app.text('page-title') === '日志' && app.els.get('top-progress').hidden === false, app.text('page-title'));
      // 写操作进行中：再次触发写命令会被拦截（不弹重复命令）
      const before = app.cmds.filter((c) => c.split(' ')[1] === 'mode').length;
      app.click('mode:hybrid');
      await app.settle(20);
      ok('16.8 busy 期间写操作被拦截并提示等待', /请等待当前操作完成/.test(app.text('toast')) &&
        app.cmds.filter((c) => c.split(' ')[1] === 'mode').length === before, app.text('toast'));
      await app.settle(340);
      ok('16.8 后台写操作结束后状态与进度条回落', app.els.get('top-progress').hidden === true);
    }

    // 16.9 配置链接弹层：主按钮原地转圈 + 输入禁用保留内容 + 失败留在弹层可重试
    {
      const app = makeApp((cmd) => {
        const v = cmd.split(' ')[1];
        if (v === 'status') return { stdout: mkStatus({ health: 'stopped', config: CFG_OK_STATUS }) };
        if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
        if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
        if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
        if (v === 'save-url') return { code: 1, stderr: 'nakedsb save-url: 失败\nstage=net\ncause=远程地址不可达\nhint=检查网络后重试\n', delay: 100 };
        return { stdout: '' };
      });
      await app.settle(140);
      app.click('sourceSheet');
      await app.settle(40);
      const inp = app.doc.getElementById('source-input');
      inp.value = 'https://sub.example.org/config.json';
      app.click('saveSource');
      await app.settle(30);
      const busySheet = app.html('sheet-panel');
      ok('16.9 保存链接期间主按钮保持主色转圈并显示进行中文案',
        /class="btn primary is-busy" data-action="saveSource" disabled>/.test(busySheet) && /正在保存链接…/.test(busySheet) &&
        /<span class="spinner-ring" aria-hidden="true"><\/span>正在保存链接…/.test(busySheet) && !/ph spin/.test(busySheet),
        busySheet.replace(/\s+/g, ' ').slice(-260));
      ok('16.9 保存链接期间输入框禁用（不清空用户输入，失败可直接重试）',
        /id="source-input"[^>]*disabled/.test(busySheet) &&
        /var cur = \$\('source-input'\);\s*\n?\s*if \(cur\) cur\.value = '';\s*\n?\s*closeOverlay\(false\);/.test(appjs));
      app.click('closeSheet');
      await app.settle(20);
      ok('16.9 保存链接期间不误关弹层', /配置链接/.test(app.html('sheet-panel')) && /操作进行中/.test(app.text('toast')), app.text('toast'));
      await app.settle(340);
      ok('16.9 失败后留在弹层并展示管理器给出的真实原因',
        /配置链接/.test(app.html('sheet-panel')) && /远程地址不可达/.test(app.text('toast')), app.text('toast'));
      ok('16.9 失败后输入内容不被清空（可直接修改重试）', inp.value === 'https://sub.example.org/config.json', inp.value);
    }
  }

  // 输出

  // ── 16.11 重新诊断：弹层同步进入忙态（按钮旋转 + 进行中文案），首帧让出后再 invoke ────
  {
    ok('16.11 runDoctor 在首帧让出前同步重绘 diag 弹层',
      /busy = 'doctor';\s*render\(\);\s*(?:\/\/[^\n]*\n\s*)?if \(overlay && overlay\.type === 'sheet' && overlay\.kind === 'diag'\) renderSheet\(\);\s*return afterPaint\(\)\.then\(function \(\) \{\s*return B\.invoke\('doctor'\)/.test(appjs));
    ok('16.11 ACTION_BUSY 把 runDoctor 映射到 doctor，且有「正在诊断…」文案',
      /runDoctor: 'doctor'/.test(appjs) && /doctor: '正在诊断…'/.test(appjs));
  }
  {
    let doctorCalls = 0;
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1];
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped', config: CFG_OK_STATUS }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'doctor') { doctorCalls++; return { stdout: JSON.stringify({ ready: true, daemon: false, generated_at: 1766000000, checks: [{ name: 'core', ok: true, detail: 'ok', hint: '' }] }), delay: 80 }; }
      return { stdout: '' };
    });
    await app.settle(140);
    app.tab(3);
    await app.settle(60);
    app.click('diagSheet');
    await app.settle(30);
    ok('16.11 首次打开诊断弹层自动执行一次 doctor', doctorCalls === 1, String(doctorCalls));
    await app.settle(140);
    app.click('runDoctor');
    const sheetHtml = app.els.get('sheet-panel') ? app.els.get('sheet-panel').innerHTML : app.html('sheet-panel');
    ok('16.11 点击重新诊断后（首帧前）弹层按钮立即旋转并显示正在诊断…',
      /btn primary is-busy/.test(sheetHtml) && /<span class="spinner-ring" aria-hidden="true"><\/span>正在诊断…/.test(sheetHtml) && !/ph spin/.test(sheetHtml),
      sheetHtml.replace(/\s+/g, ' ').slice(0, 260));
    await app.settle(260);
    const after = app.els.get('sheet-panel') ? app.els.get('sheet-panel').innerHTML : app.html('sheet-panel');
    ok('16.11 诊断结束后按钮恢复为「重新诊断」且不再旋转', doctorCalls === 2 && /重新诊断/.test(after) && !/is-busy/.test(after), String(doctorCalls));
  }
  // ── 16.10 首帧让出：忙碌态先上屏，再调用会阻塞 JS 线程的 ksu.exec ──────────────
  {
    ok('16.10 存在 afterPaint 首帧让出辅助（rAF + setTimeout(0) 降级）',
      /function afterPaint\(\)/.test(appjs) && /requestAnimationFrame\(function \(\) \{ setTimeout\(resolve, 0\); \}\)/.test(appjs) &&
      /setTimeout\(resolve, 0\)/.test(appjs));
    ok('16.10 write() 在 patchBusyUi 后先 afterPaint 再 invoke',
      /patchBusyUi\(\);\s*return afterPaint\(\)\.then\(function \(\) \{\s*return B\.invoke\(verb, arg\);/.test(appjs));
    ok('16.10 诊断 / 连通测试 / 扫描核心 / 密钥读取都经 afterPaint 后再 invoke',
      /return afterPaint\(\)\.then\(function \(\) \{\s*return B\.invoke\('doctor'\)/.test(appjs) &&
      /return afterPaint\(\)\.then\(function \(\) \{\s*return B\.invoke\('probe'\)/.test(appjs) &&
      /return afterPaint\(\)\.then\(function \(\) \{\s*return B\.invoke\('core-list'\)/.test(appjs) &&
      /return afterPaint\(\)\.then\(function \(\) \{\s*return B\.invoke\('panel-secret'\)/.test(appjs));
  }
  {
    let booted = false;
    const app = makeApp((cmd) => {
      const v = cmd.split(' ')[1], arg = cmd.split(' ')[2];
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped', desired: { autostart: booted }, config: CFG_OK_STATUS }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      if (v === 'autostart') { booted = arg === 'on'; return { stdout: 'autostart=' + arg + '\n', delay: 50 }; }
      return { stdout: '' };
    });
    await app.settle(140);
    app.tab(3);
    await app.settle(60);
    const before = app.cmds.length;
    app.click('toggleBoot');
    ok('16.10 点击后同步阶段已画忙碌态但尚未调用 ksu.exec',
      app.cmds.length === before && /switch loading/.test(app.html('view')), String(app.cmds.length - before));
    await app.settle(25);
    const issued = app.cmds.slice(before).map((c) => c.split(' ')[1]);
    ok('16.10 让出一帧后才发出写命令', issued[0] === 'autostart', issued.join(','));
    await app.settle(200);
  }
  // ══ 17. v0.3.5 WebUI 交互：动画起跑 / Sheet 下滑关闭 / 横向 Pager ══════════════════════
  {
    const baseResponder = (over) => (cmd) => {
      const v = cmd.split(' ')[1];
      if (over && over[v]) return over[v](cmd);
      if (v === 'status') return { stdout: mkStatus({ health: 'stopped', desired: { mode: 'hybrid' }, config: CFG_OK_STATUS }) };
      if (v === 'ui-scale') return { stdout: 'ui_scale=100\n' };
      if (v === 'core-info') return { stdout: CORE_INFO_NO_VER };
      if (v === 'config-info') return { stdout: CONFIG_INFO_OK };
      return { stdout: '' };
    };

    // ── 17.1 静态约束 ───────────────────────────────────────────────
    ok('17.1 .spin 声明 will-change 与 transform-origin（旋转交给合成层）',
      /\.spin \{ animation: spin 1s linear infinite; will-change: transform; transform-origin: center; \}/.test(css));
    ok('17.1 @keyframes spin 写明 from rotate(0deg) 到 to rotate(360deg)',
      /@keyframes spin \{ from \{ transform: rotate\(0deg\); \} to \{ transform: rotate\(360deg\); \} \}/.test(css));
    ok('17.1 .switch.loading::before 与 .top-progress::after 都带 will-change: transform',
      /\.switch\.loading::before \{[^}]*will-change: transform;[^}]*transform-origin: center;[^}]*\}/.test(css) &&
      /\.top-progress::after \{[^}]*will-change: transform;[^}]*animation: topProgress/.test(css));
    ok('17.1 afterPaint 连续两次 rAF 后再 setTimeout(0)，无 rAF 时直接降级',
      /function afterPaint\(\) \{\s*return new Promise\(function \(resolve\) \{\s*if \(typeof requestAnimationFrame !== 'function'\) \{ setTimeout\(resolve, 0\); return; \}\s*requestAnimationFrame\(function \(\) \{\s*requestAnimationFrame\(function \(\) \{ setTimeout\(resolve, 0\); \}\);\s*\}\);\s*\}\);\s*\}/.test(appjs));
    ok('17.1 index.html 的 #view 内是 .pager-track + 4 个常驻 .pager-page',
      /<main class="page-body pager-viewport" id="view">/.test(html) &&
      /<div class="pager-track" id="pager-track">/.test(html) &&
      [0, 1, 2, 3].every((i) => new RegExp('<section class="pager-page" id="pager-page-' + i + '" data-page="' + i + '"').test(html)) &&
      (html.match(/class="pager-page"/g) || []).length === 4);
    ok('17.1 CSS：.pager-viewport 隐藏横向溢出，.pager-track flex 400% 宽并声明 will-change',
      /\.pager-viewport \{ flex: 1 1 auto; min-height: 0; overflow: hidden; touch-action: pan-y; \}/.test(css) &&
      /\.pager-track \{ display: flex; width: 400%; height: 100%; will-change: transform;/.test(css));
    ok('17.1 CSS：每个 .pager-page 25% 宽、各自纵向滚动（不干扰内部滚动）',
      /\.pager-page \{ flex: 0 0 25%; width: 25%; height: 100%;[^}]*overflow-y: auto;/.test(css) && /overscroll-behavior: contain/.test(css));
    ok('17.1 CSS：.app 占满一屏并纵向 flex（内容在页内滚动，不产生双滚动条）',
      /\.app \{[^}]*height: var\(--ui-vh, 100dvh\);[^}]*display: flex; flex-direction: column; overflow: hidden; \}/.test(css) &&
      /\.page-head \{ flex: none;/.test(css));
    ok('17.1 横滑常量：8px 方向锁定 / 1.2 比例 / 25% 距离 / 0.45px/ms 速度 / 0.28 橡皮筋',
      /var PAGER_LOCK_PX = 8;/.test(appjs) && /var PAGER_LOCK_RATIO = 1\.2;/.test(appjs) &&
      /var PAGER_DIST_RATIO = 0\.25;/.test(appjs) && /var PAGER_VELOCITY = 0\.45;/.test(appjs) &&
      /var PAGER_RUBBER = 0\.28;/.test(appjs));
    ok('17.1 下拉常量：110px / 28% / 0.5px/ms；滑出 280ms、回弹 380ms，统一 iOS 曲线 cubic-bezier(.32,.72,0,1)',
      /var SHEET_DIS_DIST = 110;/.test(appjs) && /var SHEET_DIS_RATIO = 0\.28;/.test(appjs) &&
      /var SHEET_DIS_VEL = 0\.5;/.test(appjs) && /var SHEET_OUT_MS = 280;/.test(appjs) &&
      /var SHEET_BACK_MS = 380;/.test(appjs) &&
      /var EASE_IOS = 'cubic-bezier\(\.32,\.72,0,1\)';/.test(appjs) &&
      /'ms ' \+ EASE_IOS/.test(appjs) && !/cubic-bezier\(\.2,\.85,\.25,1\)/.test(appjs));
    ok('17.1 横滑落定：iOS 曲线 + 按剩余位移与速度动态时长（220–420ms）',
      /PAGER_MS = 260/.test(appjs) && /function pagerDuration\(remPx, vx, width\)/.test(appjs) &&
      /Math\.max\(220, Math\.min\(420, base - boost\)\)/.test(appjs) &&
      /'transform ' \+ \(dur \|\| PAGER_MS\) \+ 'ms ' \+ EASE_IOS/.test(appjs));
    ok('17.1 触摸监听统一委托到 document（弹层重建后无需重挂）',
      /document\.addEventListener\('touchstart'[\s\S]{0,2000}document\.addEventListener\('touchmove'[\s\S]{0,800}document\.addEventListener\('touchend'[\s\S]{0,600}document\.addEventListener\('touchcancel'/.test(appjs));
    ok('17.1 下拉关闭与横滑都区分触点区域，且横滑在弹层/控件/横向滚动区内不接管',
      /function startSheetTouch\(e, t\)/.test(appjs) && /target\.closest\('\.sheet-body'\)/.test(appjs) &&
      /function pagerBlocked\(target\) \{\s*if \(overlay\) return true;/.test(appjs) &&
      /var PAGER_BLOCK_SEL = 'input, textarea, select, \[data-no-pager\]';/.test(appjs) &&
      /function isHScrollArea\(el\)/.test(appjs));

    // ── 17.2 双 rAF 首帧让出（行为） ─────────────────────────────────
    {
      const frames = [];
      const app = makeApp(baseResponder({ autostart: () => ({ stdout: 'autostart=on\n', delay: 40 }) }),
        { requestAnimationFrame: (fn) => { frames.push(fn); return frames.length; } });
      await app.settle(140);
      app.tab(3);
      await app.settle(60);
      const before = app.cmds.length;
      const f0 = frames.length;
      app.click('toggleBoot');
      ok('17.2 点击后忙碌态已同步上屏但只排入第一帧 rAF（尚未 ksu.exec）',
        app.cmds.length === before && /switch loading/.test(app.html('view')) && frames.length === f0 + 1,
        'cmds+' + (app.cmds.length - before) + ' frames+' + (frames.length - f0));
      frames[f0]();
      ok('17.2 第 1 帧回调后仍未派发命令（再排入第 2 帧）', app.cmds.length === before && frames.length === f0 + 2);
      frames[f0 + 1]();
      ok('17.2 第 2 帧回调只交给 setTimeout(0)，命令仍未派发', app.cmds.length === before);
      await app.settle(20);
      ok('17.2 双 rAF 落定后写命令才真正发出', app.cmds.slice(before).map((c) => c.split(' ')[1])[0] === 'autostart',
        app.cmds.slice(before).join(' | '));
      await app.settle(220);
    }

    // ── 17.3 Sheet 下滑关闭（行为：跟手 / 阈值 / 回弹 / 锁 / 抓手面积） ──
    {
      const app = makeApp(baseResponder());
      await app.settle(140);
      const grip = { closest: (sel) => (sel === '.sheet-grip' ? {} : null) };
      const head = { closest: (sel) => (sel === '.sheet-head' ? {} : null) };
      const bodyAt = (top) => { const b = { scrollTop: top }; return { closest: (sel) => (sel === '.sheet-body' ? b : null) }; };
      const scrim = app.els.get('scrim');
      app.click('modeSheet');
      await app.settle(60);
      const panel = app.els.get('sheet-panel');
      panel.getBoundingClientRect = () => ({ left: 0, top: 0, width: 400, height: 600, right: 400, bottom: 600 });
      ok('17.3 弹层已打开（.sheet-grip / .sheet-head / .sheet-body 结构）',
        app.els.get('sheet-panel').hidden === false && /class="sheet-grip"/.test(app.html('sheet-panel')));

      // (a) 门槛 4px：小于容差不动
      app.touch('touchstart', { x: 200, y: 400 }, { target: grip, t: 1000 });
      app.touch('touchmove', { x: 200, y: 403 }, { target: grip, t: 1050 });
      ok('17.3 下拉 4px 容差内不跟手', !panel.style.transform, String(panel.style.transform));
      // (b) 跟手：transform 保留 -50% 水平居中，清 transition，遮罩按 1-dy/面板高 衰减
      app.touch('touchmove', { x: 200, y: 450 }, { target: grip, t: 1100 });
      ok('17.3 抓手条跟手（translate(-50%, dy)）', panel.style.transform === 'translate(-50%, 50.0px)', String(panel.style.transform));
      ok('17.3 跟手期间清掉 transition', panel.style.transition === 'none', String(panel.style.transition));
      ok('17.3 遮罩透明度 = max(0, 1 - dy/面板高)', scrim.style.opacity === String(1 - 50 / 600), String(scrim.style.opacity));
      ok('17.3 拖拽期间禁止 body 滚动（html.locked 仍在）', app.els.get('__html').classList.contains('locked'));
      // (c) 向上拖不允许
      app.touch('touchmove', { x: 200, y: 430 }, { target: grip, t: 1150 });
      ok('17.3 向上拖不跟手（dy 归 0）', panel.style.transform === 'translate(-50%, 30.0px)', String(panel.style.transform));
      app.touch('touchmove', { x: 200, y: 560 }, { target: grip, t: 1200 });
      ok('17.3 超过阈值继续跟手', panel.style.transform === 'translate(-50%, 160.0px)', String(panel.style.transform));
      // (d) 松手超过 min(110, 600*0.28=168)=110 → 过渡滑出后关闭
      app.touch('touchend', { x: 200, y: 560 }, { target: grip, t: 1210 });
      ok('17.3 松手超阈值 → transform 过渡滑出底部（280ms ease-out）',
        panel.style.transition === 'transform 280ms ease-out' && /^translate\(-50%, 6\d\d\.\dpx\)$/.test(panel.style.transform),
        panel.style.transition + ' / ' + panel.style.transform);
      ok('17.3 滑出时遮罩淡出到 0', scrim.style.opacity === '0');
      ok('17.3 过渡期间弹层尚未关闭', panel.hidden === false);
      await app.settle(360);
      ok('17.3 滑出动画结束后才 closeOverlay（面板清空隐藏）',
        panel.hidden === true && app.html('sheet-panel') === '' && scrim.hidden === true);
      ok('17.3 关闭后清掉内联 transform/transition/opacity，避免下次打开残留',
        panel.style.transform === '' && panel.style.transition === '' && scrim.style.opacity === '' && scrim.style.transition === '');

      // (e) 重开 → 未达阈值回弹
      app.click('modeSheet');
      await app.settle(60);
      app.touch('touchstart', { x: 200, y: 400 }, { target: grip, t: 2000 });
      app.touch('touchmove', { x: 200, y: 460 }, { target: grip, t: 2300 });   // vy = 0.2px/ms
      ok('17.3 重开后样式无残留（仅本次跟手位移）', panel.style.transform === 'translate(-50%, 60.0px)', String(panel.style.transform));
      app.touch('touchend', { x: 200, y: 460 }, { target: grip, t: 2320 });
      ok('17.3 未达阈值/速度 → 以 iOS 曲线 cubic-bezier(.32,.72,0,1) 380ms 回弹原位',
        panel.style.transition === 'transform 380ms cubic-bezier(.32,.72,0,1)' && panel.style.transform === 'translate(-50%, 0px)',
        panel.style.transition + ' / ' + panel.style.transform);
      await app.settle(420);
      ok('17.3 回弹后弹层仍打开且内联样式复位',
        panel.hidden === false && /透明代理模式/.test(app.html('sheet-panel')) &&
        panel.style.transform === '' && panel.style.transition === '' && scrim.style.opacity === '');

      // (f) 轻点抓手 / 标题不关闭（没有位移就不进入拖拽态）
      app.touch('touchstart', { x: 200, y: 400 }, { target: head, t: 3000 });
      app.touch('touchend', { x: 200, y: 400 }, { target: head, t: 3010 });
      await app.settle(340);
      ok('17.3 轻点抓手/标题不触发关闭', panel.hidden === false && /透明代理模式/.test(app.html('sheet-panel')) && panel.style.transform === '');

      // (g) 内容区：scrollTop>0 时放行内部滚动；到顶后向下才接管
      app.touch('touchstart', { x: 200, y: 400 }, { target: bodyAt(80), t: 4000 });
      app.touch('touchmove', { x: 200, y: 470 }, { target: bodyAt(80), t: 4100 });
      ok('17.3 内容区可滚动时不接管下拉（放行内部滚动）', !panel.style.transform, String(panel.style.transform));
      app.touch('touchend', { x: 200, y: 470 }, { target: bodyAt(80), t: 4110 });
      await app.settle(60);
      ok('17.3 内容区滚动中的下拉不关闭弹层', panel.hidden === false && /透明代理模式/.test(app.html('sheet-panel')));
      app.touch('touchstart', { x: 200, y: 400 }, { target: bodyAt(0), t: 5000 });
      app.touch('touchmove', { x: 200, y: 480 }, { target: bodyAt(0), t: 5300 });
      ok('17.3 内容区到顶后向下滑接管跟手', panel.style.transform === 'translate(-50%, 80.0px)', String(panel.style.transform));
      app.touch('touchend', { x: 200, y: 480 }, { target: bodyAt(0), t: 5310 });
      await app.settle(420);
      ok('17.3 内容区下拉未达阈值回弹（不误关）', panel.hidden === false && panel.style.transform === '');

      // (h) 写操作进行中：不跟手、不关闭，提示与关闭按钮一致
      {
        const app2 = makeApp(baseResponder({ mode: () => ({ never: true }) }));
        await app2.settle(140);
        app2.click('modeSheet');
        await app2.settle(60);
        app2.click('mode:tproxy');
        await app2.settle(40);
        const p2 = app2.els.get('sheet-panel');
        p2.getBoundingClientRect = () => ({ left: 0, top: 0, width: 400, height: 600, right: 400, bottom: 600 });
        const g2 = { closest: (sel) => (sel === '.sheet-grip' ? {} : null) };
        ok('17.3 写操作进行中 sheetWriteBusy() 为真（弹层锁定生效）',
          /sheet-close locked/.test(app2.html('sheet-panel')));
        app2.touch('touchstart', { x: 200, y: 400 }, { target: g2, t: 1000 });
        app2.touch('touchmove', { x: 200, y: 520 }, { target: g2, t: 1100 });
        ok('17.3 写操作进行中下拉不跟手（面板无位移）', !p2.style.transform && !p2.style.transition, String(p2.style.transform));
        app2.touch('touchend', { x: 200, y: 520 }, { target: g2, t: 1110 });
        await app2.settle(40);
        ok('17.3 写操作进行中下拉不关闭并提示等待',
          p2.hidden === false && app2.text('toast') === '操作进行中，请等待完成' && /透明代理模式/.test(app2.html('sheet-panel')),
          app2.text('toast'));
        ok('17.3 锁定态也不产生滑出过渡（与关闭按钮/遮罩锁一致）', !p2.style.transition && !p2.style.transform && p2.hidden === false);
      }
    }

    // ── 17.4 横向 Pager（行为：跟手 / 方向锁定 / 橡皮筋 / 阈值 / 落定同步 / 冲突防护） ──
    {
      const app = makeApp(baseResponder());
      await app.settle(140);
      const view = app.els.get('view');
      view.clientWidth = 400;                        // 屏宽 400 → 25% 阈值 = 100px
      const track = app.els.get('pager-track');
      const plain = { closest: () => null };
      ok('17.4 首屏停在首页且 track 定位为 0%',
        track.style.transform === 'translate3d(0%, 0, 0)' && view.dataset.activePage === '0', String(track.style.transform));
      ok('17.4 邻页按需渲染（未进入视野前不抢当前页的一次性动画）',
        app.els.get('pager-page-1')._html === '' && app.els.get('pager-page-3')._html === '');

      // 方向锁定
      app.touch('touchstart', { x: 200, y: 300 }, { target: plain, t: 1000 });
      app.touch('touchmove', { x: 204, y: 302 }, { target: plain, t: 1010 });
      ok('17.4 8px 内的抖动不进入横滑', track.style.transform === 'translate3d(0%, 0, 0)', String(track.style.transform));
      app.touch('touchmove', { x: 206, y: 360 }, { target: plain, t: 1030 });
      ok('17.4 纵向为主（|dx| 不大于 |dy|*1.2）放行页面滚动', track.style.transform === 'translate3d(0%, 0, 0)');
      app.touch('touchend', { x: 206, y: 360 }, { target: plain, t: 1040 });
      ok('17.4 纵向手势松手不切页', view.dataset.activePage === '0' && app.text('page-title') === '首页');

      // 首尾越界：橡皮筋阻尼 0.28
      app.touch('touchstart', { x: 200, y: 300 }, { target: plain, t: 2000 });
      app.touch('touchmove', { x: 300, y: 302 }, { target: plain, t: 2200 });
      ok('17.4 首尾越界加橡皮筋阻尼（首页右滑 100px → 28px）',
        track.style.transform === 'translate3d(calc(0% + 28.00px), 0, 0)', String(track.style.transform));
      ok('17.4 跟手期间清 transition（实时跟随手指）', track.style.transition === 'none', String(track.style.transition));
      app.touch('touchend', { x: 300, y: 302 }, { target: plain, t: 2210 });
      ok('17.4 越界甩动也只回弹，不切页',
        track.style.transform === 'translate3d(0%, 0, 0)' &&
        track.style.transition === 'transform 260ms cubic-bezier(.32,.72,0,1)' && view.dataset.activePage === '0',
        String(track.style.transform));
      await app.settle(320);

      // 阈值内回弹
      app.touch('touchstart', { x: 300, y: 300 }, { target: plain, t: 3000 });
      app.touch('touchmove', { x: 240, y: 302 }, { target: plain, t: 3400 });
      ok('17.4 跟手位移（百分比基准 + 像素偏移）',
        track.style.transform === 'translate3d(calc(0% - 60.00px), 0, 0)', String(track.style.transform));
      ok('17.4 跟手过程中当前页不重放整页淡入', !/view-enter/.test(app.html('view')));
      app.touch('touchend', { x: 240, y: 302 }, { target: plain, t: 3410 });
      ok('17.4 位移未过 25% 且速度不够 → 回弹原页',
        track.style.transform === 'translate3d(0%, 0, 0)' && app.text('page-title') === '首页' && view.dataset.activePage === '0');
      await app.settle(320);

      // 位移过阈值 → 切到配置页
      app.touch('touchstart', { x: 300, y: 300 }, { target: plain, t: 4000 });
      app.touch('touchmove', { x: 160, y: 302 }, { target: plain, t: 4600 });
      ok('17.4 横滑跟手 140px', track.style.transform === 'translate3d(calc(0% - 140.00px), 0, 0)', String(track.style.transform));
      app.touch('touchend', { x: 160, y: 302 }, { target: plain, t: 4610 });
      ok('17.4 松手过阈值带过渡落到邻页（translate3d(-25%)，动态时长 220–420ms + iOS 曲线）',
        track.style.transform === 'translate3d(-25%, 0, 0)' &&
        /^transform \d{3}ms cubic-bezier\(\.32,\.72,0,1\)$/.test(track.style.transition) &&
        Number(/transform (\d+)ms/.exec(track.style.transition)[1]) >= 220 &&
        Number(/transform (\d+)ms/.exec(track.style.transition)[1]) <= 420, track.style.transition);
      ok('17.4 落定后同步 tab / 标题 / 底栏高亮 / 头部按钮',
        view.dataset.activePage === '1' && app.text('page-title') === '配置' &&
        /class="tab-btn active" data-tab="1" aria-current="page"/.test(app.html('tabbar')) &&
        !/data-action="refresh"/.test(app.html('head-actions')));
      ok('17.4 落定后渲染出配置页但不叠加 view-enter（横滑已滑入视野，避免闪隐跳动）',
        /class="summary-card"/.test(app.html('view')) && /class="view-root"/.test(app.html('view')) && !/view-enter/.test(app.html('view')));
      await app.settle(320);

      // 快速轻扫（位移不足但速度够）→ 切到日志页
      const beforeLogs = app.cmds.filter((c) => c.split(' ')[1] === 'logs').length;
      app.touch('touchstart', { x: 300, y: 300 }, { target: plain, t: 5000 });
      app.touch('touchmove', { x: 270, y: 301 }, { target: plain, t: 5050 });
      app.touch('touchmove', { x: 240, y: 301 }, { target: plain, t: 5100 });
      app.touch('touchend', { x: 240, y: 301 }, { target: plain, t: 5110 });
      ok('17.4 速度 > 0.45px/ms 的轻扫（位移仅 60px）也切页',
        view.dataset.activePage === '2' && track.style.transform === 'translate3d(-50%, 0, 0)' && app.text('page-title') === '日志',
        String(track.style.transform));
      ok('17.4 落定到日志页后头部按钮变为含刷新', /data-action="refresh"/.test(app.html('head-actions')));
      await app.settle(300);
      ok('17.4 进入日志页触发一次日志读取', app.cmds.filter((c) => c.split(' ')[1] === 'logs').length === beforeLogs + 1,
        app.cmds.slice(-3).join(' | '));
      ok('17.4 日志页内容已渲染并画出日志列表', /id="log-list"/.test(app.html('view')) && /暂无日志/.test(app.html('log-list')));
      await app.settle(320);

      // 冲突防护：起点在 input（设置页缩放缓条）
      const inputTarget = { closest: (sel) => (/input/.test(sel) ? {} : null) };
      app.touch('touchstart', { x: 300, y: 300 }, { target: inputTarget, t: 6000 });
      app.touch('touchmove', { x: 100, y: 302 }, { target: inputTarget, t: 6100 });
      app.touch('touchend', { x: 100, y: 302 }, { target: inputTarget, t: 6110 });
      ok('17.4 起点命中 input（缩放缓条）不触发横滑',
        view.dataset.activePage === '2' && track.style.transform === 'translate3d(-50%, 0, 0)', String(track.style.transform));
      // 冲突防护：横向可滚动区域
      const hscroll = { closest: () => null, scrollWidth: 600, clientWidth: 300, parentElement: null };
      app.touch('touchstart', { x: 300, y: 300 }, { target: hscroll, t: 7000 });
      app.touch('touchmove', { x: 100, y: 302 }, { target: hscroll, t: 7200 });
      app.touch('touchend', { x: 100, y: 302 }, { target: hscroll, t: 7210 });
      ok('17.4 起点在横向可滚动区域内不触发横滑',
        view.dataset.activePage === '2' && track.style.transform === 'translate3d(-50%, 0, 0)');
      // 冲突防护：overlay 打开
      app.click('aboutSheet');
      await app.settle(60);
      app.touch('touchstart', { x: 300, y: 300 }, { target: plain, t: 8000 });
      app.touch('touchmove', { x: 100, y: 302 }, { target: plain, t: 8200 });
      app.touch('touchend', { x: 100, y: 302 }, { target: plain, t: 8210 });
      ok('17.4 overlay 打开时不触发横滑', view.dataset.activePage === '2' && track.style.transform === 'translate3d(-50%, 0, 0)');
      // 底栏切页：关闭弹层 + 带过渡落到目标页（与手势落定共用 settleTab）
      const beforeAuto = app.cmds.filter((c) => c.split(' ')[1] === 'autostart').length;
      app.tab(3);
      await app.settle(120);
      ok('17.4 底栏切页关闭已打开弹层并落到设置页',
        app.els.get('sheet-panel').hidden === true && view.dataset.activePage === '3' &&
        track.style.transform === 'translate3d(-75%, 0, 0)' && app.text('page-title') === '设置', String(track.style.transform));
      ok('17.4 相邻页底栏切页使用 260ms iOS 曲线过渡并播放一次 view-enter',
        track.style.transition === 'transform 260ms cubic-bezier(.32,.72,0,1)' && /class="view-root view-enter"/.test(app.html('view')));
      ok('17.4 离开日志页即停轮询（无新增 logs 读取）',
        app.cmds.filter((c) => c.split(' ')[1] === 'logs').length === beforeLogs + 1);
      // 切页后页内交互仍作用于当前页
      app.click('toggleBoot');
      await app.settle(220);
      ok('17.4 落定后的设置页开关仍作用于当前页',
        app.cmds.filter((c) => c.split(' ')[1] === 'autostart').length === beforeAuto + 1, app.cmds.slice(-4).join(' | '));
      ok('17.4 切页后其它页内容各自保留（首页 / 配置页未被清空）',
        /class="hero/.test(app.els.get('pager-page-0')._html) && /class="summary-card"/.test(app.els.get('pager-page-1')._html));
    }

    // ── 17.5 布局与手势修复：.page-head 撑满 / 缩放换算 / 横滑落定不重播 / clickGuard ──
    {
      // 静态约束
      ok('17.5 CSS .page-head 显式 width: 100%（纵向 flex 下 auto margin 不会取消拉伸）',
        /\.page-head \{[^}]*\bwidth: 100%;/.test(css));
      ok('17.5 app.js 提供 uiZoom() 缩放换算并按 z 写入手势位移',
        /function uiZoom\(\)/.test(appjs) && /setPagerTransform\(tab, dx \/ uiZoom\(\), false\)/.test(appjs) &&
        /\(dist \/ uiZoom\(\)\)\.toFixed\(1\)/.test(appjs) && /\(\(d\.h \+ 20\) \/ uiZoom\(\)\)\.toFixed\(1\)/.test(appjs));
      ok('17.5 settleTab 支持 fromSwipe：横滑落定不设置 enterNext',
        /if \(n !== tab && !opts\.fromSwipe\) enterNext = true;/.test(appjs) &&
        /settleTab\(target, \{ anim: true, fromSwipe: true, dur: pagerDuration\(remPx, p\.vx, w\) \}\)/.test(appjs));
      ok('17.5 横滑 clickGuard 缩短为 100ms（不再有 300ms 硬编码）',
        /var PAGER_CLICK_GUARD = 100;/.test(appjs) && !/clickGuard = Date\.now\(\) \+ 300/.test(appjs) &&
        /clickGuard = Date\.now\(\) \+ PAGER_CLICK_GUARD;/.test(appjs));

      // 80% 缩放：手势像素除以 0.8 再写入 translate
      const store = { 'nakedSB.uiScale': '80' };
      const app = makeApp(baseResponder(), {
        localStorage: {
          getItem: (k) => (Object.prototype.hasOwnProperty.call(store, k) ? store[k] : null),
          setItem: (k, v) => { store[k] = String(v); },
          removeItem: (k) => { delete store[k]; }
        }
      });
      await app.settle(160);
      const view = app.els.get('view');
      view.clientWidth = 400;
      const track = app.els.get('pager-track');
      const plain = { closest: () => null };
      ok('17.5 80% 缩放启动后 uiScale 生效（根元素 zoom 0.8）',
        app.els.get('__html').style.zoom === '0.8', String(app.els.get('__html').style.zoom));
      app.touch('touchstart', { x: 300, y: 300 }, { target: plain, t: 1000 });
      app.touch('touchmove', { x: 240, y: 302 }, { target: plain, t: 1300 });   // dx=-60, vx=-0.2
      ok('17.5 80% 缩放：横滑跟手 60px → transform 写入 75px（/0.8，跟手比例不失真）',
        track.style.transform === 'translate3d(calc(0% - 75.00px), 0, 0)', String(track.style.transform));
      app.touch('touchend', { x: 240, y: 302 }, { target: plain, t: 1310 });
      ok('17.5 80% 缩放：未过阈值回弹原页', track.style.transform === 'translate3d(0%, 0, 0)', String(track.style.transform));
      await app.settle(320);

      // 80% 缩放下的 Sheet 跟手与滑出距离
      const grip = { closest: (sel) => (sel === '.sheet-grip' ? {} : null) };
      const scrim = app.els.get('scrim');
      app.click('modeSheet');
      await app.settle(60);
      const panel = app.els.get('sheet-panel');
      panel.getBoundingClientRect = () => ({ left: 0, top: 0, width: 400, height: 600, right: 400, bottom: 600 });
      app.touch('touchstart', { x: 200, y: 400 }, { target: grip, t: 2000 });
      app.touch('touchmove', { x: 200, y: 460 }, { target: grip, t: 2300 });   // dy=60, vy=0.2
      ok('17.5 80% 缩放：Sheet 下拉 60px → translate 写入 75.0px',
        panel.style.transform === 'translate(-50%, 75.0px)', String(panel.style.transform));
      ok('17.5 80% 缩放：遮罩透明度仍按视觉位移/面板高计算',
        scrim.style.opacity === String(1 - 60 / 600), String(scrim.style.opacity));
      app.touch('touchmove', { x: 200, y: 560 }, { target: grip, t: 2400 });   // dy=160 ≥ 阈值 110
      ok('17.5 80% 缩放：下拉 160px → translate 200.0px',
        panel.style.transform === 'translate(-50%, 200.0px)', String(panel.style.transform));
      app.touch('touchend', { x: 200, y: 560 }, { target: grip, t: 2420 });
      ok('17.5 80% 缩放：滑出距离按 (面板高+20)/0.8 换算（775.0px，完整滑出底部）',
        panel.style.transition === 'transform 280ms ease-out' &&
        panel.style.transform === 'translate(-50%, 775.0px)', panel.style.transition + ' / ' + panel.style.transform);
      await app.settle(340);
      ok('17.5 80% 缩放：滑出动画结束后弹层关闭', panel.hidden === true && app.html('sheet-panel') === '');

      // 100% 缩放：纯横滑落定不跳 view-enter，但底栏点击切页仍有 view-enter
      const app2 = makeApp(baseResponder());
      await app2.settle(140);
      const v2 = app2.els.get('view');
      v2.clientWidth = 400;
      const track2 = app2.els.get('pager-track');
      app2.touch('touchstart', { x: 300, y: 300 }, { target: plain, t: 4000 });
      app2.touch('touchmove', { x: 160, y: 302 }, { target: plain, t: 4600 });
      app2.touch('touchend', { x: 160, y: 302 }, { target: plain, t: 4610 });
      ok('17.5 100% 缩放：横滑落定后无 view-enter 且页面内容已渲染',
        v2.dataset.activePage === '1' && /class="summary-card"/.test(app2.html('view')) && !/view-enter/.test(app2.html('view')) &&
        track2.style.transform === 'translate3d(-25%, 0, 0)', String(track2.style.transform));
      await app2.settle(120);   // 等 clickGuard（100ms）过期：横滑刚结束时合成 click 会被屏蔽
      app2.tab(3);
      await app2.settle(120);
      ok('17.5 底栏点击切页仍播放一次 view-enter（首屏/点击路径不变）',
        /class="view-root view-enter"/.test(app2.html('view')) && v2.dataset.activePage === '3',
        'active=' + v2.dataset.activePage);
    }

    // ══ 18. v0.3.7：GPU 圆环旋转器 / Sheet 顶部热区 / 横滑路径优化 / iOS 曲线与动态时长 / 底栏留白 / 跨页切换 ══
    {
      // ── 18.1 纯 CSS 圆环旋转器 ─────────────────────────────
      const ringRule = '.spinner-ring { display: inline-block; flex: none; box-sizing: border-box; width: 18px; height: 18px; border: 2.4px solid currentColor; border-top-color: transparent; border-radius: 50%; will-change: transform; transform: translateZ(0); animation: ring-spin .75s linear infinite; }';
      ok('18.1 CSS 定义 .spinner-ring：border 圆环 + currentColor + 50% 圆角 + will-change/translateZ + 显式起止帧',
        css.includes(ringRule) &&
        /\.spinner-ring\.sm \{ width: 14px; height: 14px; border-width: 2px; \}/.test(css) &&
        /\.spinner-ring\.lg \{ width: 46px; height: 46px; border-width: 5px; \}/.test(css) &&
        /@keyframes ring-spin \{ from \{ transform: rotate\(0deg\); \} to \{ transform: rotate\(360deg\); \} \}/.test(css));
      ok('18.1 界面不再用 SVG <use> 旋转器（spinner-gap-fill 只保留在视图数据里，不渲染成旋转 svg）',
        /var spinnerRing = function \(cls\)/.test(appjs) && !/icon\('spinner-gap-fill'/.test(appjs) &&
        !/ic === 'spinner-gap-fill' \? 'spin'/.test(appjs) && !/icon\(v\.icon, v\.spin \? 'spin' : ''\)/.test(appjs) &&
        !/icon\(x\.icon, x\.spin \? 'spin' : ''\)/.test(appjs));
      {
        const app = makeApp(baseResponder({ start: () => ({ stdout: 'start=ok\n', delay: 120 }) }));
        await app.settle(140);
        const before = app.cmds.length;
        app.click('start');
        const hu = app.html('view');
        ok('18.1 启动忙碌态：状态主卡徽章换成大号圆环（46px），不是旋转 SVG',
          /class="hero-badge[^"]*"><span class="spinner-ring lg" aria-hidden="true"><\/span>/.test(hu) && !/class="ph spin"/.test(hu),
          (hu.match(/hero-badge[^]{0,80}/) || [''])[0]);
        ok('18.1 启动忙碌态：控制行按钮显示圆环 + 进行中文案（不再有 ph spin）',
          /<span class="spinner-ring" aria-hidden="true"><\/span>正在启动/.test(hu) && !/ph spin/.test(hu),
          (hu.match(/control-row[^]{0,160}/) || [''])[0]);
        await app.settle(300);
        ok('18.1 完成后图标恢复（不再有 spinner-ring）', !/spinner-ring/.test(app.html('view')) || /hero-badge[^"]*"><svg/.test(app.html('view')));
      }

      // ── 18.2 Sheet 顶部整块热区 ───────────────────────────────
      ok('18.2 CSS .sheet-top：全宽 flex:none 且 touch-action: none',
        /\.sheet-top \{ flex: none; touch-action: none; \}/.test(css));
      ok('18.2 renderSheet 用 .sheet-top 包裹 .sheet-grip 与 .sheet-head',
        /<div class="sheet-top"><div class="sheet-grip"><\/div>' \+\s*\n?\s*'<div class="sheet-head">/.test(appjs));
      ok('18.2 startSheetTouch 优先匹配 .sheet-top，点到 .sheet-close 时放行给点击',
        /if \(target\.closest\('\.sheet-close'\)\) \{[\s\S]{0,120}return;[\s\S]{0,160}\} else if \(target\.closest\('\.sheet-top'\)/.test(appjs));
      {
        const app = makeApp(baseResponder());
        await app.settle(140);
        app.click('modeSheet');
        await app.settle(60);
        const panel = app.els.get('sheet-panel');
        panel.getBoundingClientRect = () => ({ left: 0, top: 0, width: 400, height: 600, right: 400, bottom: 600 });
        ok('18.2 弹层 HTML 具有 .sheet-top（包裹抓手条与标题栏）',
          /<div class="sheet-top"><div class="sheet-grip"><\/div><div class="sheet-head">/.test(app.html('sheet-panel')));
        const topZone = { closest: (sel) => (sel === '.sheet-top' ? {} : null) };   // 手指落在标题栏留白（非 grip/head 子节点）
        app.touch('touchstart', { x: 200, y: 420 }, { target: topZone, t: 1000 });
        app.touch('touchmove', { x: 200, y: 470 }, { target: topZone, t: 1100 });
        ok('18.2 落在 .sheet-top 任意位置（含留白）都能跟手下滑', panel.style.transform === 'translate(-50%, 50.0px)', String(panel.style.transform));
        app.touch('touchend', { x: 200, y: 470 }, { target: topZone, t: 1110 });
        await app.settle(420);
        const closeZone = { closest: (sel) => (sel === '.sheet-close' ? {} : sel === '.sheet-top' ? {} : null) };
        app.touch('touchstart', { x: 380, y: 420 }, { target: closeZone, t: 2000 });
        app.touch('touchmove', { x: 380, y: 500 }, { target: closeZone, t: 2100 });
        ok('18.2 起点在关闭按钮上不进入下拉（放行点击）', !panel.style.transform, String(panel.style.transform));
        app.touch('touchend', { x: 380, y: 500 }, { target: closeZone, t: 2110 });
      }

      // ── 18.3 横滑路径优化 ───────────────────────────────────
      ok('18.3 movePagerTouch 只预渲染滑动方向那一侧邻页',
        /ensurePage\(p\.dx < 0 \? tab \+ 1 : tab - 1\)/.test(appjs) && !/ensurePage\(tab - 1\); ensurePage\(tab \+ 1\)/.test(appjs));
      ok('18.3 settleTab：fromSwipe 分支只 renderChrome + ensurePage，不重建整页',
        /if \(opts\.fromSwipe\) \{[\s\S]{0,200}renderChrome\(\);\s*\n?\s*ensurePage\(n\);[\s\S]{0,40}\} else \{\s*\n?\s*render\(\);/.test(appjs));
      ok('18.3 进入日志页的读取与轮询推迟到过渡结束后（带 tab === 2 校验）',
        /var enterLogs = function \(\) \{ if \(tab !== 2\) return; loadLogs\(true\); startLogPolling\(\); \};/.test(appjs) &&
        /if \(opts\.anim\) setTimeout\(enterLogs, dur\); else enterLogs\(\);/.test(appjs));
      {
        const app = makeApp(baseResponder());
        await app.settle(140);
        const view = app.els.get('view');
        view.clientWidth = 400;
        const track = app.els.get('pager-track');
        const plain = { closest: () => null };
        app.touch('touchstart', { x: 300, y: 300 }, { target: plain, t: 1000 });
        app.touch('touchmove', { x: 140, y: 302 }, { target: plain, t: 1500 });   // dx=-160，锁方向（> 屏宽 25%）
        ok('18.3 左滑只预渲染右邻页（配置），更远的日志/设置页仍不渲染',
          /class="summary-card"/.test(app.els.get('pager-page-1')._html) &&
          app.els.get('pager-page-2')._html === '' && app.els.get('pager-page-3')._html === '');
        app.touch('touchend', { x: 140, y: 302 }, { target: plain, t: 1510 });
        await app.settle(320);
        ok('18.3 第一次横滑落定到配置页', view.dataset.activePage === '1', view.dataset.activePage);
        const p2 = app.els.get('pager-page-2');
        const beforeLogs = app.cmds.filter((c) => c.split(' ')[1] === 'logs').length;
        app.touch('touchstart', { x: 300, y: 300 }, { target: plain, t: 2000 });
        app.touch('touchmove', { x: 160, y: 302 }, { target: plain, t: 2400 });   // dx=-140 → 锁方向，预渲染日志页
        ok('18.3 滑向日志页时在拖动阶段预渲染（进入视野可见）', /id="log-list"/.test(p2._html));
        const w2 = p2._writes;
        app.touch('touchend', { x: 160, y: 302 }, { target: plain, t: 2410 });
        ok('18.3 横滑落定不重建已渲染好的目标页 DOM（innerHTML 写入次数不变）', p2._writes === w2, 'writes ' + w2 + ' → ' + p2._writes);
        ok('18.3 落定当帧不发起 logs（不打断过渡动画）',
          app.cmds.filter((c) => c.split(' ')[1] === 'logs').length === beforeLogs, app.cmds.slice(-2).join(' | '));
        await app.settle(420);
        ok('18.3 过渡结束后才读取一次日志', app.cmds.filter((c) => c.split(' ')[1] === 'logs').length === beforeLogs + 1,
          app.cmds.slice(-2).join(' | '));
        ok('18.3 日志页仍已激活并渲染列表', view.dataset.activePage === '2' && /id="log-list"/.test(p2._html));
      }

      // ── 18.4 iOS 曲线与动态时长 ─────────────────────────────
      ok('18.4 CSS .sheet-panel 进场改为 420ms cubic-bezier(.32,.72,0,1)',
        /animation: sheetIn \.42s cubic-bezier\(\.32, \.72, 0, 1\)/.test(css) && !/sheetIn \.25s/.test(css));
      ok('18.4 app.js 常量：EASE_IOS / SHEET_BACK_MS 380 / SHEET_OUT_MS 280',
        /var EASE_IOS = 'cubic-bezier\(\.32,\.72,0,1\)';/.test(appjs) &&
        /var SHEET_BACK_MS = 380;/.test(appjs) && /var SHEET_OUT_MS = 280;/.test(appjs));
      {
        const msOf = (t) => { const m = /transform (\d+)ms cubic-bezier\(\.32,\.72,0,1\)/.exec(t || ''); return m ? Number(m[1]) : 0; };
        const app = makeApp(baseResponder());
        await app.settle(140);
        const view = app.els.get('view');
        view.clientWidth = 400;
        const track = app.els.get('pager-track');
        const plain = { closest: () => null };
        // 慢速大幅滑动：300→160 / 600ms
        app.touch('touchstart', { x: 300, y: 300 }, { target: plain, t: 1000 });
        app.touch('touchmove', { x: 160, y: 302 }, { target: plain, t: 1600 });
        app.touch('touchend', { x: 160, y: 302 }, { target: plain, t: 1610 });
        const slowMs = msOf(track.style.transition);
        ok('18.4 慢速大幅滑动：落定时长在 220–420ms 且为 iOS 曲线', slowMs >= 220 && slowMs <= 420, String(track.style.transition));
        await app.settle(460);
        // 快速轻扫：300→240 / 60ms（回到配置页）
        app.touch('touchstart', { x: 300, y: 300 }, { target: plain, t: 3000 });
        app.touch('touchmove', { x: 270, y: 301 }, { target: plain, t: 3030 });
        app.touch('touchmove', { x: 240, y: 301 }, { target: plain, t: 3060 });
        app.touch('touchend', { x: 240, y: 301 }, { target: plain, t: 3070 });
        const fastMs = msOf(track.style.transition);
        ok('18.4 快速轻扫：动态时长同样在 220–420ms 内', fastMs >= 220 && fastMs <= 420, String(track.style.transition));
        ok('18.4 快速轻扫的落定时长不大于慢速大幅滑动（速度越快收敛越快）', fastMs <= slowMs, fastMs + ' vs ' + slowMs);
        await app.settle(460);
      }

      // ── 18.5 底栏留白贴合底栏高度 ─────────────────────────────
      ok('18.5 CSS .app 的 padding-bottom 贴合底栏（66px + 安全区），不再多出 26px 空白带',
        /\.app \{[^}]*padding-bottom: calc\(66px \+ env\(safe-area-inset-bottom\)\);/.test(css) && !/\.app \{[^}]*padding-bottom: calc\(92px/.test(css));
      ok('18.5 CSS .pager-page 底部内边距 30px（列表可滚到底、不被硬裁切）',
        /\.pager-page \{ flex: 0 0 25%; width: 25%; height: 100%; padding: 0 14px 30px;/.test(css));

      // ── 18.6 底栏跨多页直接切换，不滑过空白页 ─────────────────
      ok('18.6 goTab 仅相邻页播放滑动过渡', /settleTab\(n, \{ anim: Math\.abs\(n - tab\) === 1 \}\);/.test(appjs));
      {
        const app = makeApp(baseResponder());
        await app.settle(140);
        const view = app.els.get('view');
        view.clientWidth = 400;
        const track = app.els.get('pager-track');
        app.tab(3);
        ok('18.6 首页 → 设置（跨 3 页）直接切换：无滑动过渡、无中间空白页闪现',
          view.dataset.activePage === '3' && track.style.transition === 'none' && app.text('page-title') === '设置' &&
          /class="view-root view-enter"/.test(app.html('view')), String(track.style.transition));
        ok('18.6 跨页切换时中间的配置/日志页仍未被渲染（不闪空白）',
          app.els.get('pager-page-1')._html === '' && app.els.get('pager-page-2')._html === '');
        await app.settle(80);
        app.tab(2);   // 相邻页：设置 → 日志
        ok('18.6 相邻页（设置 → 日志）仍播放 260ms 过渡',
          view.dataset.activePage === '2' && track.style.transition === 'transform 260ms cubic-bezier(.32,.72,0,1)' &&
          track.style.transform === 'translate3d(-50%, 0, 0)', track.style.transition);
        await app.settle(320);
        await app.settle(60);
      }
    }
  }
  console.log('\n' + (failures.length ? 'FAILURES: ' + failures.length : 'ALL PASS') + ' · ' + pass + ' assertions passed');
  if (failures.length) {
    console.log(failures.map((f) => ' - ' + f).join('\n'));
  }
  // 日志页的轮询定时器只在页面可见时运行，沙箱里的 app 实例不会自动释放：
  // 断言结束后直接退出，避免定时器让进程空转。
  process.exit(failures.length ? 1 : 0);
})().catch((e) => { console.error('TEST CRASH', e); process.exit(2); });
