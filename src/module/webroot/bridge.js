/* NakedSB WebUI · Root WebUI 桥（window.ksu）与数据层
 * 无外部依赖；可在浏览器（window）与 Node（globalThis）中加载，便于离线测试。
 * 约定：
 *   ksu.exec(command, JSON.stringify(options), callbackName) -> window[callbackName](errno, stdout, stderr)
 * 命令固定 /data/adb/modules/NakedSB/sb <verb> [arg]，verb 走常量白名单，参数只接受受控值。
 */
(function (root) {
  'use strict';

  var SB_DIR = '/data/adb/modules/NakedSB';
  var SB = SB_DIR + '/sb';
  var PANEL_URL = 'http://127.0.0.1:9090/ui/';
  var CORE_PATH = '/data/adb/sing-box/bin/sing-box';
  var UI_PATH = '/data/adb/sing-box/ui/';
  var SCALE_MIN = 80, SCALE_MAX = 120, SCALE_STEP = 5, SCALE_DEFAULT = 100;
  // 自动更新间隔（分钟，最低 15，默认 1440=24 小时，最高 43200=30 天）
  var UPDATE_MIN = 15, UPDATE_MAX = 43200, UPDATE_DEFAULT = 1440;
  // 透明代理模式：hybrid = IPv4 TCP REDIRECT + UDP TPROXY（IPv6 不变）；tproxy = 全部 TPROXY。
  // status 未给出 desired.mode 时按 tproxy 处理（旧版向后兼容）。
  var MODE_DEFAULT = 'tproxy';
  var MODE_LABELS = { hybrid: '混合模式', tproxy: 'TPROXY 模式' };

  // ── 参数校验器：每个 verb 只允许受控取值 ───────────────
  var RE = {
    onoff: /^(on|off)$/,
    rollback: /^(config|core)$/,
    scope: /^(off|all|uid-list|exclude)$/,
    mode: /^(hybrid|tproxy)$/,
    category: /^(core|service|net)$/,
    level: /^(error|warn|info|debug)$/,
    tail: /^[1-9][0-9]{0,3}$/,
    scale: /^[0-9]{2,3}$/,
    b64url: /^[A-Za-z0-9_-]{1,262144}$/,
    // scope-apps 载荷 + 可选模式（uid | exclude），两者之间只有一个空格。
    scopeApps: /^[A-Za-z0-9_-]{1,262144}(?: (?:uid|exclude))?$/,
    // core-install 的文件名：可选 <目录序号>/ 前缀 + 安全 basename，禁止 .. 与空白。
    coreName: /^(?:[0-9]{1,3}\/)?[A-Za-z0-9][A-Za-z0-9._+-]{0,119}$/,
    coreSha: /^[0-9a-fA-F]{64}$/,
    json: /^--json$/
  };
  // 整条命令的终检：不含空白外控制字符、引号、分号、管道、$、反引号。
  var COMMAND_SAFE = /^\/data\/adb\/modules\/NakedSB\/sb(?: [A-Za-z0-9_.\/:=-]+)*$/;

  // verb 表：write=需要串行且超时后需对账；secret=输出不进日志/缓存。
  var VERBS = {
    'start': { write: true, timeout: 250000 },
    'stop': { write: true, timeout: 90000 },
    'restart': { write: true, timeout: 320000 },
    'recover': { write: true, timeout: 320000, destructive: true },
    'status': { args: ['--json'], timeout: 45000 },
    'doctor': { args: ['--json'], timeout: 80000 },
    'logs': { timeout: 45000 },
    'core-check': { timeout: 45000 },
    'core-info': { args: ['--json'], timeout: 45000 },
    'config-check': { timeout: 45000 },
    'config-info': { args: ['--json'], timeout: 45000 },
    'save-url': { write: true, timeout: 45000 },
    'update': { write: true, timeout: 600000 },
    'rollback': { write: true, timeout: 480000, destructive: true },
    'scope': { write: true, timeout: 90000 },
    'scope-apps': { write: true, timeout: 90000 },
    'mode': { write: true, timeout: 60000 },
    'tether': { write: true, timeout: 60000 },
    'autostart': { write: true, timeout: 45000 },
    'auto-update': { write: true, timeout: 45000 },
    'auto-update-interval': { write: true, timeout: 45000 },
    'panel': { write: true, timeout: 480000 },
    'panel-secret': { timeout: 45000, secret: true },
    'probe': { args: ['--json'], timeout: 40000 },
    'core-list': { args: ['--json'], timeout: 45000 },
    'core-install': { write: true, timeout: 300000, destructive: true },
    'ui-scale': { write: true, timeout: 45000 }
  };

  function bad(message) {
    var err = new Error(message);
    err.code = 'EBADARG';
    return err;
  }

  function checkScale(value) {
    var n = Number(value);
    if (!Number.isFinite(n) || Math.round(n) !== n) throw bad('ui-scale 必须是 80..120 的整数');
    if (n < SCALE_MIN || n > SCALE_MAX) throw bad('ui-scale 必须在 80..120');
    if (!RE.scale.test(String(n))) throw bad('ui-scale 取值不合法');
    return String(n);
  }

  function normalizeUpdateInterval(value) {
    var n = Number(value);
    if (!Number.isFinite(n) || Math.round(n) !== n) return UPDATE_DEFAULT;
    if (n < UPDATE_MIN || n > UPDATE_MAX) return UPDATE_DEFAULT;
    return n;
  }

  function checkUpdateInterval(value) {
    var s = String(value);
    if (!/^\d{1,5}$/.test(s)) throw bad('auto-update-interval 必须是 15..43200 的整数');
    var n = Number(s);
    if (n < UPDATE_MIN || n > UPDATE_MAX) throw bad('auto-update-interval 必须在 15..43200（分钟）');
    return String(n);
  }

  /* buildCommand(verb, arg) -> 完整命令行；非法输入抛出 EBADARG，绝不透传。 */
  function buildCommand(verb, arg) {
    if (typeof verb !== 'string' || !Object.prototype.hasOwnProperty.call(VERBS, verb)) {
      throw bad('未在白名单中的命令: ' + String(verb));
    }
    var spec = VERBS[verb];
    var parts = [SB, verb];
    var a = arg === undefined || arg === null ? '' : String(arg);

    switch (verb) {
      case 'status': case 'doctor': case 'core-info': case 'config-info':
      case 'probe': case 'core-list':
        parts.push('--json');
        if (a !== '') throw bad(verb + ' 不接受参数');
        break;
      case 'start': case 'stop': case 'restart': case 'recover':
      case 'core-check': case 'config-check': case 'update': case 'panel-secret':
        if (a !== '') throw bad(verb + ' 不接受参数');
        break;
      case 'save-url':
        if (!RE.b64url.test(a)) throw bad('save-url 只接受 base64url 参数');
        parts.push(a);
        break;
      case 'scope-apps': {
        // arg: "<base64url>" 或 "<base64url> exclude"；模式只接受 uid / exclude。
        if (!RE.scopeApps.test(a)) throw bad('scope-apps 只接受 base64url 参数（可带 uid 或 exclude）');
        var sc = a.split(' ');
        parts.push(sc[0]);
        if (sc.length > 1) parts.push(sc[1]);
        break;
      }
      case 'rollback':
        if (!RE.rollback.test(a)) throw bad('rollback 只接受 config 或 core');
        parts.push(a);
        break;
      case 'scope':
        if (!RE.scope.test(a)) throw bad('scope 只接受 off、all、uid-list 或 exclude');
        parts.push(a);
        break;
      case 'autostart': case 'auto-update': case 'panel': case 'tether':
        if (!RE.onoff.test(a)) throw bad(verb + ' 只接受 on 或 off');
        parts.push(a);
        break;
      case 'core-install': {
        // arg: "<名称>" 或 "<名称> <SHA-256>"；名称 = [<目录序号>/]<basename>。
        var ci = a.split(' ');
        if (ci.length > 2) throw bad('core-install 用法为 <名称> [SHA-256]');
        var cname = ci[0], csha = ci.length > 1 ? ci[1] : '';
        if (!cname || cname.indexOf('..') >= 0 || !RE.coreName.test(cname)) throw bad('core-install 只接受安全的文件名');
        parts.push(cname);
        if (csha !== '') {
          if (!RE.coreSha.test(csha)) throw bad('core-install 的 SHA-256 必须是 64 位十六进制');
          parts.push(csha.toLowerCase());
        }
        break;
      }
      case 'mode':
        if (!RE.mode.test(a)) throw bad('mode 只接受 hybrid 或 tproxy');
        parts.push(a);
        break;
      case 'ui-scale':
        if (a === 'get') { parts.push('get'); break; }
        if (a.indexOf('set:') !== 0) throw bad('ui-scale 用法为 get 或 set:<80..120>');
        parts.push('set');
        parts.push(checkScale(a.slice(4)));
        break;
      case 'auto-update-interval':
        if (a === 'get') { parts.push('get'); break; }
        if (a.indexOf('set:') !== 0) throw bad('auto-update-interval 用法为 get 或 set:<15..43200>');
        parts.push('set');
        parts.push(checkUpdateInterval(a.slice(4)));
        break;
      case 'logs': {
        // arg: { category, level, tail }；全部走受控取值。
        var opt = arg && typeof arg === 'object' ? arg : {};
        var category = opt.category === undefined ? 'service' : String(opt.category);
        if (!RE.category.test(category)) throw bad('logs 分类只接受 core、service 或 net');
        parts.push('--category', category);
        if (opt.level !== undefined && opt.level !== '' && opt.level !== 'all') {
          var level = String(opt.level);
          if (!RE.level.test(level)) throw bad('logs 级别只接受 error、warn、info 或 debug');
          parts.push('--level', level);
        }
        if (opt.tail !== undefined) {
          var tail = String(opt.tail);
          if (!RE.tail.test(tail)) throw bad('logs 行数只接受 1..9999');
          parts.push('--tail', tail);
        }
        break;
      }
      default:
        throw bad('命令未实现: ' + verb);
    }

    var command = parts.join(' ');
    if (!COMMAND_SAFE.test(command)) throw bad('生成的命令未通过安全校验');
    if (spec.args && spec.args.length && command.indexOf(' ' + spec.args[0]) === -1) throw bad('命令缺少必需标志');
    return command;
  }

  // ── 环境能力 ────────────────────────────────
  function getKsu() {
    var k = root.ksu;
    return k && typeof k.exec === 'function' ? k : null;
  }
  function capabilities() {
    var k = root.ksu;
    var download = root.ksu_download;
    return {
      ksu: getKsu() !== null,
      listPackages: !!(k && typeof k.listPackages === 'function'),
      packagesInfo: !!(k && typeof k.getPackagesInfo === 'function'),
      toast: !!(k && typeof k.toast === 'function'),
      openExternal: !!(download && typeof download.openExternal === 'function'),
      moduleInfo: !!(k && typeof k.moduleInfo === 'function')
    };
  }

  function iconUrl(pkg) {
    if (!pkg || !/^[A-Za-z0-9_.]+$/.test(pkg)) return '';
    return 'ksu://icon/' + pkg;
  }

  /* normalizePackages 把 ksu.listPackages/getPackagesInfo 的多形态输出归一。
   * 兼容：数组 of {packageName,label/name,uid,userId,isSystem}；字段名大小写/下划线不限。 */
  function normalizePackage(raw) {
    if (!raw || typeof raw !== 'object') return null;
    var pkg = raw.packageName || raw.package || raw.pkg || raw.name;
    if (typeof pkg !== 'string' || !/^[A-Za-z0-9_.]+$/.test(pkg)) return null;
    var uid = Number(raw.uid !== undefined ? raw.uid : raw.appId !== undefined ? raw.appId : NaN);
    if (!Number.isFinite(uid) || uid <= 0) return null;
    var user = Number(raw.userId !== undefined ? raw.userId : raw.user !== undefined ? raw.user : 0);
    if (!Number.isFinite(user) || user < 0) user = 0;
    var label = raw.label || raw.appName || raw.name || raw.packageName || pkg;
    return {
      package: pkg,
      uid: Math.trunc(uid),
      user: Math.trunc(user),
      label: String(label).slice(0, 120),
      system: !!raw.isSystem,
      icon: iconUrl(pkg)
    };
  }

  /* probeApps() 返回 { mode: 'pm'|'manual', apps: [...], reason }。
   * 先能力探测；接口缺失时给出明确原因，回退为“受控包名/UID 列表”。 */
  function probeApps() {
    var k = root.ksu;
    var caps = capabilities();
    var out = { mode: 'manual', apps: [], reason: '', canPick: false };
    if (!caps.ksu) { out.reason = '未检测到 Root WebUI 桥接环境'; return out; }
    if (!caps.listPackages) { out.reason = '当前 WebUI 容器未提供应用列表接口，可改为粘贴包名列表'; return out; }
    var list;
    try { list = k.listPackages('user'); } catch (e) { list = null; }
    if (typeof list === 'string') { try { list = JSON.parse(list); } catch (e2) { list = null; } }
    if (!Array.isArray(list)) {
      try { list = k.listPackages(); } catch (e3) { list = null; }
      if (typeof list === 'string') { try { list = JSON.parse(list); } catch (e4) { list = null; } }
    }
    if (!Array.isArray(list) || !list.length) { out.reason = '未能从系统包服务读取应用列表，可改为粘贴包名列表'; return out; }
    var names = list.map(function (x) { return typeof x === 'string' ? x : (x && (x.packageName || x.package || x.name)); }).filter(Boolean);
    var meta = [];
    if (caps.packagesInfo && names.length) {
      try {
        var info = k.getPackagesInfo(JSON.stringify(names));
        if (typeof info === 'string') info = JSON.parse(info);
        if (Array.isArray(info)) meta = info;
      } catch (e5) { meta = []; }
    }
    var byName = {}, apps = [];
    meta.forEach(function (m) {
      var n = normalizePackage(m);
      if (n) { byName[n.package] = n; }
    });
    names.forEach(function (name) {
      if (byName[name]) { apps.push(byName[name]); return; }
      var fallback = normalizePackage({ packageName: name, uid: undefined });
      if (fallback) apps.push(fallback);
    });
    if (!apps.length) {
      // 只有包名、没有 UID：标记为需人工补全，仍不放开自由输入。
      out.mode = 'manual';
      out.pkgOnly = names.slice(0, 400);
      out.reason = '已读取包名但缺少 UID 信息，请使用包名 + UID 列表方式';
      return out;
    }
    apps.sort(function (x, y) { return x.label.localeCompare(y.label, 'zh-Hans-CN'); });
    out.mode = 'pm';
    out.apps = apps;
    out.canPick = true;
    return out;
  }

  /* parseManualApps 解析受控的“包名 UID”行列表（每行 package uid [user]），
   * 任何不合法行都被丢弃并在 dropped 中计数；不接受执行任何输入。 */
  function parseManualApps(text) {
    var apps = [], dropped = 0;
    String(text || '').split(/\r?\n/).forEach(function (line) {
      var t = line.trim();
      if (!t) return;
      var m = t.split(/[\s,;]+/);
      var pkg = m[0], uid = Number(m[1]), user = m.length > 2 ? Number(m[2]) : 0;
      if (!/^[A-Za-z0-9_.]{2,120}$/.test(pkg) || !Number.isFinite(uid) || uid <= 0 || uid > 99999999) { dropped++; return; }
      if (!Number.isFinite(user) || user < 0) user = 0;
      apps.push({ package: pkg, uid: Math.trunc(uid), user: Math.trunc(user), label: pkg, icon: iconUrl(pkg) });
    });
    return { apps: apps, dropped: dropped };
  }

  // ── base64url ──────────────────────────────
  function utf8Bytes(str) {
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(str);
    var out = [], i, c; // 仅覆盖 BMP 的降级路径（Node/旧 WebView 有 TextEncoder，不走这里）
    for (i = 0; i < str.length; i++) {
      c = str.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
    return out;
  }
  function b64urlEncode(str) {
    var bytes = utf8Bytes(String(str));
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    var b64 = typeof btoa === 'function' ? btoa(bin) : Buffer.from(bin, 'binary').toString('base64');
    return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function b64urlDecode(text) {
    var b64 = String(text).replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4) b64 += '=';
    var bin = typeof atob === 'function' ? atob(b64) : Buffer.from(b64, 'base64').toString('binary');
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    if (typeof TextDecoder !== 'undefined') return new TextDecoder().decode(bytes);
    return bin;
  }
  function encodeApps(apps) {
    var entries = (apps || []).map(function (a) {
      return { package: String(a.package), uid: Math.trunc(Number(a.uid)), user: Math.trunc(Number(a.user || 0)) };
    }).filter(function (a) { return /^[A-Za-z0-9_.]{2,120}$/.test(a.package) && a.uid > 0; });
    return { arg: b64urlEncode(JSON.stringify(entries)), count: entries.length };
  }

  // ── 串行队列 + exec ──────────────────────────
  var seq = 0;
  var chain = Promise.resolve();
  var bus = { opSeq: 0, inflight: null, lateDiscarded: 0, latePending: 0, total: 0 };
  var LATE = {};
  var LATE_LIMIT = 200;

  /* dropCallback 把回调名从 window/globalThis 上删除；删除失败时置为 undefined，
   * 保证不会再被晚到的调用触发。 */
  function dropCallback(name) {
    try { delete root[name]; } catch (e) { root[name] = undefined; }
    if (root[name] !== undefined) { try { root[name] = undefined; } catch (e2) { /* noop */ } }
  }
  /* markLate 记录超时后仍可能到达结果的 opId（有界，避免长会话里无限增长）。 */
  function markLate(opId, verb) {
    LATE[opId] = { verb: verb, at: Date.now() };
    var keys = Object.keys(LATE);
    if (keys.length > LATE_LIMIT) {
      keys.sort(function (a, b) { return Number(a.slice(2)) - Number(b.slice(2)); });
      for (var i = 0; i < keys.length - LATE_LIMIT; i++) delete LATE[keys[i]];
    }
    bus.latePending = Object.keys(LATE).length;
  }

  /* enqueue 只用于写命令：同一时刻只有一个写操作在途，按提交顺序执行。 */
  function enqueue(task) {
    var run = chain.then(task, task);
    chain = run.then(function () {}, function () {});
    return run;
  }

  /* invoke(verb, arg) -> Promise<{ok, errno, stdout, stderr, timedOut, unavailable,...}> */
  function invoke(verb, arg) {
    var command;
    try {
      command = buildCommand(verb, arg);
    } catch (e) {
      return Promise.resolve({ ok: false, invalid: true, error: e.message, command: '', stdout: '', stderr: '' });
    }
    // 只读命令（status / core-info / config-info / logs 等）不进入串行写队列：
    // 写命令仍按提交顺序串行，只读查询可以并行，Promise.all 才会真正并发提速。
    // 写命令仍然整体串行，绝不并发修改规则或状态。
    var timeout = VERBS[verb].timeout;
    var run = function () {
      return new Promise(function (resolve) {
        var ksu = getKsu();
        if (!ksu) {
          resolve({ ok: false, unavailable: true, verb: verb, command: command, stdout: '', stderr: '' });
          return;
        }
        var opId = 'op' + (++seq);
        var cbName = 'nsb_cb_' + opId + '_' + Date.now();
        var entry = { opId: opId, verb: verb, command: command, settled: false };
        bus.total++;
        bus.inflight = verb;
        var timer = setTimeout(function () {
          if (entry.settled) return;
          entry.settled = true;
          markLate(opId, verb);
          bus.inflight = null;
          // 超时即删除 window 上的回调名：不留闭包，也不留它引用的回调参数。
          // 晚到的结果按操作代号丢弃（不重放写命令）。
          dropCallback(cbName);
          resolve({ ok: false, timedOut: true, opId: opId, verb: verb, command: command, errno: null, stdout: '', stderr: '' });
        }, timeout);
        root[cbName] = function (errno, stdout, stderr) {
          if (entry.settled) {           // 迟到结果：按 opId 丢弃，不再结算任何 Promise
            if (LATE[opId]) { bus.lateDiscarded++; delete LATE[opId]; bus.latePending = Object.keys(LATE).length; }
            dropCallback(cbName);
            return;
          }
          entry.settled = true;
          clearTimeout(timer);
          bus.inflight = null;
          dropCallback(cbName);
          var code = Number(errno);
          resolve({
            ok: code === 0, errno: code, opId: opId, verb: verb, command: command,
            stdout: String(stdout || ''), stderr: String(stderr || '')
          });
        };
        try {
          ksu.exec(command, JSON.stringify({}), cbName);
        } catch (e) {
          entry.settled = true;
          clearTimeout(timer);
          bus.inflight = null;
          dropCallback(cbName);
          resolve({ ok: false, error: String((e && e.message) || e), verb: verb, command: command, stdout: '', stderr: '' });
        }
      });
    };
    if (VERBS[verb].write) return enqueue(run);
    return run();
  }

  // ── 输出解析 ─────────────────────────────────
  function safeJson(text) {
    if (!text) return null;
    try { return JSON.parse(text); } catch (e) { return null; }
  }
  function parseKV(text) {
    var out = {};
    String(text || '').split(/\r?\n/).forEach(function (line) {
      var i = line.indexOf('=');
      if (i <= 0) return;
      out[line.slice(0, i)] = line.slice(i + 1);
    });
    return out;
  }
  function parseError(stderr, errno) {
    var kv = parseKV(stderr);
    var detail = [];
    Object.keys(kv).forEach(function (k) {
      var m = /^detail\.(\d+)$/.exec(k);
      if (m) detail[Number(m[1])] = kv[k];
    });
    return {
      stage: kv.stage || 'client',
      cause: kv.cause || '操作未能完成，请查看日志或运行诊断',
      hint: kv.hint || '',
      kind: kv.kind || '',
      retryable: kv.retryable === 'true',
      detail: detail.filter(Boolean)
    };
  }

  /* parseStatus 把 `sb status --json` 归一为 UI 需要的结构；不合法返回 null。 */
  function parseStatus(stdout) {
    var doc = safeJson(stdout);
    if (!doc || typeof doc !== 'object' || typeof doc.health !== 'string') return null;
    var desired = doc.desired || {};
    var actual = doc.actual || {};
    var listeners = actual.listeners || {};
    var core = doc.core || {};
    var config = doc.config || {};
    var retry = doc.retry || {};
    var monitors = doc.monitors || {};
    var network = doc.network_detail || null;
    var error = doc.error || null;
    return {
      raw: doc,
      health: doc.health,
      desired: {
        running: !!desired.running,
        scope: desired.scope || 'off',
        mode: normalizeMode(desired.mode),
        // 热点 / USB 共享接管：旧版管理器没有该字段时按关闭处理。
        tether: !!desired.tether,
        uids: Array.isArray(desired.uids) ? desired.uids : [],
        autostart: !!desired.autostart,
        autoUpdate: !!desired.auto_update,
        autoUpdateInterval: normalizeUpdateInterval(desired.auto_update_interval),
        panel: !!desired.panel,
        uiScale: Number(desired.ui_scale) || 100
      },
      actual: {
        core: actual.core || 'unknown',
        network: actual.network || 'unknown',
        // panel 是管理器核验到的控制接口实际状态；旧版本不提供时为 null（未知），
        // 不能拿 desired.panel 冒充实际状态。
        panel: typeof actual.panel === 'boolean' ? actual.panel : null,
        listeners: { tcp4: !!listeners.tcp4, udp4: !!listeners.udp4, tcp6: !!listeners.tcp6, udp6: !!listeners.udp6 },
        detail: Array.isArray(actual.detail) ? actual.detail : []
      },
      core: { version: core.version || '', pid: Number(core.pid) || 0, loadedPath: core.loaded_path || '', generation: Number(core.generation) || 0 },
      scope: doc.scope || desired.scope || 'off',
      lastVerified: Number(doc.last_verified) || 0,
      revision: Number(doc.revision) || 0,
      error: error && typeof error === 'object' ? {
        stage: error.stage || '', cause: error.cause || '', hint: error.hint || '',
        retryable: !!error.retryable, detail: Array.isArray(error.detail) ? error.detail : []
      } : null,
      retry: {
        core: retry.core || { attempts: 0, next_at: 0, reason: null },
        network: retry.network || { attempts: 0, next_at: 0, reason: null }
      },
      monitors: { netlink: monitors.netlink || 'unknown', inotify: monitors.inotify || 'unknown', supervisor: !!monitors.supervisor },
      network: network ? {
        state: network.state || 'unknown', lease: network.lease || '', scope: network.scope || '',
        mark: network.mark || '', table: Number(network.table) || 0, pref: Number(network.pref) || 0,
        problem: network.problem || '', detail: Array.isArray(network.detail) ? network.detail : []
      } : null,
      config: {
        sourceSaved: !!config.source_saved,
        generation: Number(config.generation) || 0,
        updatedAt: Number(config.updated_at) || 0,
        lastError: config.last_error === undefined ? null : config.last_error,
        remote: config.remote || ''
      }
    };
  }

  var SCOPE_LABELS = { off: '已关闭', all: '全部应用' };
  function scopeLabelOf(st) {
    if (!st) return '未知';
    if (st.desired.scope === 'off' || st.desired.scope === '') return SCOPE_LABELS.off;
    if (st.desired.scope === 'all') return SCOPE_LABELS.all;
    var n = st.desired.uids ? st.desired.uids.length : 0;
    // exclude：uids 是“排除列表”，其余应用全部接管。
    if (st.desired.scope === 'exclude') return n ? '已排除 ' + n + ' 个应用' : '排除指定应用（未选择）';
    return n ? '已选 ' + n + ' 个应用' : '指定应用（未选择）';
  }

  /* deriveView(st, transient) -> 首页渲染需要的状态视图。
   * transient: { kind: 'start'|'stop'|'restart'|'recover'|... } 表示本地正在进行的操作；
   * 返回的 health 细分：ok / core_only / degraded / unknown / stopped / starting / stopping / starting-core。 */
  function deriveView(st, transient) {
    var kind = transient && transient.kind ? transient.kind : '';
    if (kind === 'start') return { health: 'starting', tone: 'busy', icon: 'spinner-gap-fill', spin: true, title: '启动中', subtitle: '正在启动核心与接管…' };
    if (kind === 'stop') return { health: 'stopping', tone: 'busy', icon: 'spinner-gap-fill', spin: true, title: '停止中', subtitle: '正在停止服务并恢复网络…' };
    if (kind === 'restart') return { health: 'starting', tone: 'busy', icon: 'spinner-gap-fill', spin: true, title: '重启中', subtitle: '正在重启核心与接管…' };
    if (kind === 'recover') return { health: 'stopping', tone: 'busy', icon: 'spinner-gap-fill', spin: true, title: '重试接管', subtitle: '正在重新应用透明接管规则…' };
    if (!st) return { health: 'unknown', tone: 'unknown', icon: 'question-fill', title: '状态未知', subtitle: '未能读取状态文档' };

    var h = st.health;
    var cause = st.error ? st.error.cause : '';
    var details = [];
    if (st.error && st.error.detail && st.error.detail.length) details = details.concat(st.error.detail);
    if (st.network && st.network.detail && st.network.detail.length) details = details.concat(st.network.detail);
    if (!details.length && st.actual.detail.length) details = details.concat(st.actual.detail);
    var hint = st.error ? st.error.hint : '';

    if (h === 'ok') {
      return { health: 'ok', tone: 'good', icon: 'check-fat-fill', title: '运行正常', subtitle: scopeLabelOf(st) + ' · 已核验接管', hint: '' };
    }
    if (h === 'core_only') {
      return { health: 'core_only', tone: 'only', icon: 'shield-check-fill', title: '仅核心运行', subtitle: '核心运行中，透明接管已关闭', hint: '' };
    }
    if (h === 'stopped') {
      return { health: 'stopped', tone: 'off', icon: 'power-fill', title: '已停止', subtitle: st.config.sourceSaved ? '核心与配置已就绪，等待启动' : '尚未添加配置链接' };
    }
    if (h === 'unknown') {
      // service.busy：管理器还在后台核验接管（刚完成写操作或重载）。这不是失败，
      // 只能显示“等待核验”，等下一次 status 给出确定结果。
      var busy = !!(st.error && st.error.stage === 'service.busy');
      return {
        health: 'unknown', tone: 'unknown', icon: 'question-fill',
        title: busy ? '等待核验' : '接管状态未知',
        subtitle: cause || (busy ? '管理器正在复核接管状态' : '无法确认当前接管'),
        details: details, hint: hint || '运行诊断查看具体对象', repairable: true
      };
    }
    if (h === 'degraded') {
      var netState = st.network ? st.network.state : '';
      var title = '接管异常';
      if (!st.desired.running) title = '已停止但仍有接管残留';
      else if (st.actual.core !== 'running') title = '核心未运行';
      return {
        health: 'degraded', tone: 'bad', icon: 'shield-warning-fill', title: title,
        subtitle: cause || details[0] || ('网络状态 ' + (netState || '未知')),
        details: details, hint: hint, retryable: !!(st.error && st.error.retryable), repairable: true
      };
    }
    return { health: 'unknown', tone: 'unknown', icon: 'question-fill', title: '状态未知', subtitle: '未知的 health 取值: ' + String(h), details: details };
  }

  /* parseDoctor 解析 `sb doctor --json`。
   * checks 覆盖全部检查项（含 cgroup 归属与 TCP 建连核验）：detail/hint 可能是字符串、
   * 数组或对象，统一转成可读文本，避免对象被渲染成 [object Object]。 */
  function doctorText(value) {
    if (value === null || value === undefined) return '';
    if (typeof value === 'string') return value;
    if (typeof value === 'object') {
      if (Array.isArray(value)) return value.map(doctorText).filter(Boolean).join(' · ');
      return Object.keys(value).map(function (k) { return k + '=' + String(value[k]); }).join(' · ');
    }
    return String(value);
  }
  function parseDoctor(stdout) {
    var doc = safeJson(stdout);
    if (!doc || typeof doc !== 'object') return null;
    var checks = Array.isArray(doc.checks) ? doc.checks.map(function (c) {
      return { name: String(c.name || ''), ok: !!c.ok, detail: doctorText(c.detail), hint: doctorText(c.hint) };
    }) : [];
    return {
      ready: !!doc.ready,
      daemon: !!doc.daemon_running,
      generatedAt: Number(doc.generated_at) || 0,
      checks: checks,
      core: doc.core || null,
      config: doc.config || null,
      probe: doc.netrules_probe || null
    };
  }
  function parseDoctorKV(stderrText) {
    // doctor 在非 JSON 模式下输出 check.<name>=ok|fail；错误时 stderr 是结构化的。
    return parseError(stderrText, 1);
  }

  /* parseLogs: manager 行格式为 "2006-01-02T15:04:05Z07:00 nakedsb[cat] LEVEL msg"。
     归一为 {time:'HH:MM:SS', level, msg}，level 用于页内级别筛选。 */
  function parseLogs(stdout) {
    var lines = String(stdout || '').split(/\r?\n/).filter(function (l) { return l.trim() !== ''; });
    return lines.map(function (line) {
      var m = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})?)\s+nakedsb\[[^\]]+\]\s+(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\s+(.*)$/i.exec(line.trim());
      if (!m) return { time: '', level: '', msg: line };
      var lvl = (m[2] || '').toLowerCase();
      if (lvl === 'warning') lvl = 'warn';
      if (lvl === 'fatal') lvl = 'error';
      if (lvl === 'trace') lvl = 'debug';
      return { time: m[1].slice(11, 19), level: lvl, msg: m[3] };
    });
  }

  function statusSummaryText(st) {
    if (!st) return '';
    var out = [];
    out.push('health=' + st.health);
    out.push('desired.running=' + st.desired.running);
    out.push('desired.scope=' + st.desired.scope);
    out.push('desired.mode=' + st.desired.mode);
    out.push('desired.tether=' + st.desired.tether);
    out.push('actual.core=' + st.actual.core);
    out.push('actual.network=' + st.actual.network);
    out.push('core.version=' + (st.core.version || '—'));
    out.push('core.pid=' + st.core.pid);
    out.push('revision=' + st.revision);
    if (st.network) out.push('network.state=' + st.network.state + (st.network.lease ? ' lease=' + st.network.lease : ''));
    if (st.error) out.push('error.stage=' + st.error.stage + ' cause=' + st.error.cause);
    return out.join('\n');
  }

  /* probeItem / parseProbe：解析 `sb probe --json` 的四项连通测试结果。
   * 只接受固定字段（ok/ms/detail），不展示任何地址或凭据。 */
  function probeItem(raw) {
    raw = raw && typeof raw === 'object' ? raw : {};
    return {
      ok: !!raw.ok,
      ms: Math.max(0, Number(raw.ms) || 0),
      detail: String(raw.detail === undefined || raw.detail === null ? '' : raw.detail)
    };
  }
  function parseProbe(stdout) {
    var doc = safeJson(stdout);
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return null;
    return {
      ok: !!doc.ok,
      testedAt: Number(doc.tested_at) || 0,
      ingress: probeItem(doc.ingress),
      dns: probeItem(doc.dns),
      direct: probeItem(doc.direct),
      proxy: probeItem(doc.proxy)
    };
  }

  /* parseCoreList 解析 `sb core-list --json`。
   * 候选文件名里出现路径分隔符、反引号、".." 或不合规字符的条目一律丢弃，
   * 保证界面只会展示与发送安全的 basename。 */
  var CORE_KINDS = { binary: '二进制', archive: '压缩包', other: '其它' };
  function coreListName(raw) {
    var name = String(raw === undefined || raw === null ? '' : raw);
    if (!name || name.indexOf('/') >= 0 || name.indexOf('\\') >= 0 || name.indexOf('..') >= 0) return '';
    if (!/^[A-Za-z0-9][A-Za-z0-9._+-]{0,119}$/.test(name)) return '';
    return name;
  }
  function parseCoreList(stdout) {
    var doc = safeJson(stdout);
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return null;
    var dirs = (Array.isArray(doc.dirs) ? doc.dirs : []).map(function (x) { return String(x); });
    var items = [];
    (Array.isArray(doc.items) ? doc.items : []).forEach(function (it) {
      if (!it || typeof it !== 'object') return;
      var name = coreListName(it.name);
      if (!name) return;
      var kind = String(it.kind || 'other');
      if (!Object.prototype.hasOwnProperty.call(CORE_KINDS, kind)) kind = 'other';
      items.push({
        dir: String(it.dir === undefined || it.dir === null ? '' : it.dir),
        name: name,
        size: Math.max(0, Number(it.size) || 0),
        mtime: Math.max(0, Number(it.mtime) || 0),
        kind: kind
      });
    });
    var skipped = [];
    (Array.isArray(doc.skipped) ? doc.skipped : []).forEach(function (sk) {
      if (!sk || typeof sk !== 'object') return;
      var name = coreListName(sk.name);
      if (!name) return;
      skipped.push({
        dir: String(sk.dir === undefined || sk.dir === null ? '' : sk.dir),
        name: name,
        reason: String(sk.reason === undefined || sk.reason === null ? '' : sk.reason).slice(0, 120)
      });
    });
    return { dirs: dirs, items: items, skipped: skipped };
  }

  function toast(message) {
    var k = root.ksu;
    if (k && typeof k.toast === 'function') {
      try { k.toast(String(message)); return true; } catch (e) { return false; }
    }
    return false;
  }
  function openExternal(url) {
    var d = root.ksu_download;
    if (!url || url !== PANEL_URL) return false;
    if (d && typeof d.openExternal === 'function') {
      try { d.openExternal(url); return true; } catch (e) { return false; }
    }
    return false;
  }

  function normalizeScale(value) {
    if (value === null || value === undefined || value === '') return SCALE_DEFAULT;
    var n = Number(value);
    if (!Number.isFinite(n)) return SCALE_DEFAULT;
    return Math.min(SCALE_MAX, Math.max(SCALE_MIN, Math.round(n / SCALE_STEP) * SCALE_STEP));
  }
  /* normalizeMode：desired.mode 缺省（旧版管理器）时回落到 tproxy，保持向后兼容。 */
  function normalizeMode(value) {
    return String(value || '') === 'hybrid' ? 'hybrid' : MODE_DEFAULT;
  }

  // ── 核心/配置/写操作结果判定（纯函数，便于离线测试） ──────────
  var CORE_LABELS = { ok: '已识别', pending: '待检测', missing: '未安装', invalid: '不可用' };
  var CONFIG_HEADINGS = { ready: '当前配置可用', pending: '等待下载配置', empty: '尚无配置', invalid: '配置校验失败', checking: '配置待校验' };

  /* coreState(o) 判定核心是否可用。
   * 数据来自 `sb core-info --json`（core.Inspect 已校验父目录、普通文件、ELF64 LSB AArch64 与执行位）
   * 与可选的 `sb core-check` 输出（version=…）。
   * 可用 = 文件存在 + 架构兼容 + 可执行；版本只是附带信息：版本未知时状态为 pending（待检测），
   * 绝不因为读不到版本就把已正确放置的核心判成“未安装”。 */
  function coreState(o) {
    o = o || {};
    var err = o.error || null;
    var doc = o.doc && typeof o.doc === 'object' ? o.doc : null;
    var disk = doc && doc.disk && typeof doc.disk === 'object' ? doc.disk : null;
    if (o.ok && !disk) {
      err = { stage: 'core.inspect', cause: '未能读取核心磁盘信息', hint: '点击重新检测或查看日志' };
    }
    var version = '';
    if (disk && disk.version) version = String(disk.version);
    else if (doc && doc.running_version) version = String(doc.running_version);
    else if (o.checkVersion) version = String(o.checkVersion);
    if (o.ok && disk) {
      return {
        state: version ? 'ok' : 'pending',
        available: true,
        pending: !version,
        version: version,
        label: version ? CORE_LABELS.ok : CORE_LABELS.pending,
        info: {
          path: disk.path || CORE_PATH, version: version, size: Number(disk.size) || 0,
          mode: disk.mode || '', elf: disk.elf || '', sha256: disk.sha256 || '',
          loadedPath: doc.loaded_path || '', runningVersion: doc.running_version || '',
          checked: disk.checked === undefined ? null : !!disk.checked
        },
        error: null
      };
    }
    var cause = (err && err.cause) || '核心检查失败';
    var missing = /核心不存在/.test(cause);
    // 提示面向用户：管理器给出的 CLI 式建议（含 sb 命令）一律换成界面内的下一步操作。
    var hint = (err && err.hint) || '';
    if (!hint || /\bsb\s+[a-z]/.test(hint)) hint = '点击重新检测或查看日志';
    return {
      state: missing ? 'missing' : 'invalid',
      available: false,
      pending: false,
      version: version,
      label: missing ? CORE_LABELS.missing : CORE_LABELS.invalid,
      info: null,
      error: {
        stage: (err && err.stage) || 'core.inspect',
        cause: cause,
        hint: hint
      }
    };
  }

  /* configState(o) 判定配置展示状态：首次安装（未保存链接 / 已保存未下载）不是校验失败；
   * 只有 config.json 已下载但 config.Parse 失败（stage=config.validate）才是“配置校验失败”。 */
  function configState(o) {
    o = o || {};
    var saved = !!o.sourceSaved;
    var downloaded = !!o.downloaded;
    var err = o.error || null;
    var stage = err ? String(err.stage || '') : '';
    var cause = err ? String(err.cause || '') : '';
    var hint = err ? String(err.hint || '') : '';
    var summary = o.summary && typeof o.summary === 'object' ? o.summary : null;
    if (o.infoOk) {
      return { key: 'ready', available: true, heading: CONFIG_HEADINGS.ready, tone: '', error: null, summary: summary };
    }
    // 只有磁盘上确实有一份已下载的配置时，校验失败才是“配置校验失败”；
    // 首次配置（尚未下载过配置）即使管理器报校验类错误，也只是“尚无配置/等待下载”。
    if (stage === 'config.validate' && downloaded) {
      return {
        key: 'invalid', available: false, heading: CONFIG_HEADINGS.invalid, tone: 'bad',
        error: { stage: stage, cause: cause || '配置未通过校验', hint: hint }, summary: null
      };
    }
    if (stage === 'config.read' || !downloaded) {
      return {
        key: saved ? 'pending' : 'empty', available: false,
        heading: saved ? CONFIG_HEADINGS.pending : CONFIG_HEADINGS.empty,
        tone: saved ? 'warn' : 'off', error: null, summary: null
      };
    }
    // 已下载但校验结果还不可用（config-info 超时或其它错误）：保留可启动判定，不冒充“校验失败”。
    return {
      key: 'checking', available: true, heading: CONFIG_HEADINGS.checking, tone: 'warn',
      error: err ? { stage: stage || 'config.info', cause: cause || '配置检查未完成', hint: hint } : null,
      summary: summary
    };
  }

  /* snapStatus 取一份状态快照，用于写操作前后的对账比较。 */
  function snapStatus(st) {
    if (!st) return null;
    return {
      health: st.health, core: st.actual.core, network: st.actual.network,
      running: st.desired.running, scope: st.desired.scope, mode: st.desired.mode, uids: (st.desired.uids || []).slice(),
      tether: st.desired.tether,
      autostart: st.desired.autostart, autoUpdate: st.desired.autoUpdate, autoUpdateInterval: st.desired.autoUpdateInterval, panel: st.desired.panel,
      panelActual: st.actual.panel,
      configGeneration: st.config.generation, configUpdatedAt: st.config.updatedAt,
      sourceSaved: st.config.sourceSaved, lastError: st.config.lastError
    };
  }

  function sameUids(a, b) {
    var x = (a || []).map(Number).sort(function (m, n) { return m - n; });
    var y = (b || []).map(Number).sort(function (m, n) { return m - n; });
    if (x.length !== y.length) return false;
    for (var i = 0; i < x.length; i++) if (x[i] !== y[i]) return false;
    return true;
  }

  function expectedUidsFromArg(arg) {
    var raw = null;
    try { raw = JSON.parse(b64urlDecode(String(arg || ''))); } catch (e) { raw = null; }
    if (!Array.isArray(raw)) return null;
    var uids = [];
    raw.forEach(function (a) {
      var uid = Math.trunc(Number(a && a.uid));
      if (uid > 0 && uids.indexOf(uid) < 0) uids.push(uid);
    });
    return uids;
  }

  /* verifyOutcome(kind, arg, st, before) 用 `sb status --json` 的真实状态判定写操作是否达成预期。
   * 命令返回码为 0 不等于成功：只有 health/actual/desired 达到预期才算成功，
   * 否则返回 met=false 以及 status 里的 stage/cause/hint。 */
  function verifyOutcome(kind, arg, st, before) {
    if (!st) {
      return { met: false, skipped: false, reason: '未能读取最新状态，无法确认操作结果', stage: 'status', cause: '状态读取失败', hint: '点击刷新重新读取' };
    }
    var e = st.error || {};
    function fail(reason) {
      return { met: false, skipped: false, reason: reason, stage: e.stage || '', cause: e.cause || '', hint: e.hint || '' };
    }
    function pass(note, extra) {
      var out = { met: true, skipped: false, reason: '', stage: '', cause: '', hint: '', note: note || '', unchanged: false };
      if (extra) for (var k in extra) if (Object.prototype.hasOwnProperty.call(extra, k)) out[k] = extra[k];
      return out;
    }
    function unchanged() {
      return !before || (st.config.generation === before.configGeneration && st.config.updatedAt === before.configUpdatedAt);
    }
    var d = st.desired, a = st.actual, h = st.health;
    var on = arg === 'on';
    /* scopeMet 复核范围开启后的真实状态：服务在运行时必须真的接管成功；
     * 服务未运行时只保存了意图，不能报告“已接管”。 */
    function scopeMet(kind, count) {
      if (!d.running) {
        return pass('接管范围已保存，启动服务后生效', { pending: true });
      }
      if (a.core !== 'running') return fail('核心未运行（' + a.core + '）');
      var name = kind === 'all' ? '全应用' : (kind === 'exclude' ? '排除列表' : '指定应用');
      if (a.network !== 'up' || h !== 'ok') return fail(name + '接管未达成：network=' + a.network + ' health=' + h);
      return pass();
    }

    switch (kind) {
      case 'start':
      case 'restart':
        if (!d.running) return fail('管理器未记录启动意图');
        if (a.core !== 'running') return fail('核心未运行（' + a.core + '）');
        if (d.scope === 'off') return h === 'core_only' ? pass() : fail('期望仅核心运行，实际 health=' + h);
        if (a.network !== 'up' || h !== 'ok') return fail('透明接管未达成：network=' + a.network + ' health=' + h);
        return pass();
      case 'stop':
        if (d.running) return fail('管理器仍记录运行意图');
        if (a.core === 'running') return fail('核心仍在运行');
        if (a.network !== 'down') return fail('透明接管未完全撤销：network=' + a.network);
        return h === 'stopped' ? pass() : fail('health=' + h + '，未回到已停止');
      case 'recover':
        if (!d.running) return a.network === 'down' ? pass() : fail('仍有接管残留：network=' + a.network);
        if (a.core !== 'running') return fail('核心未运行（' + a.core + '）');
        if (d.scope === 'off') return h === 'core_only' ? pass() : fail('期望仅核心运行，实际 health=' + h);
        if (a.network !== 'up' || h !== 'ok') return fail('重试接管未达成：network=' + a.network + ' health=' + h);
        return pass();
      case 'update':
        if (st.config.lastError) return fail('配置更新失败：' + st.config.lastError);
        // 内容与上一份完全相同时管理器不会推进 generation/updated_at：这是成功，不是失败。
        if (unchanged()) {
          if (e.stage && /config|update/.test(e.stage)) return fail('配置更新未完成：' + (e.cause || e.stage));
          return pass('配置内容无变化，已是最新', { unchanged: true });
        }
        return pass();
      case 'rollback':
        if (arg === 'core') {
          if (h === 'degraded' || h === 'unknown') return fail('核心回滚后状态异常：health=' + h);
          return pass();
        }
        if (st.config.lastError) return fail('配置回滚失败：' + st.config.lastError);
        if (unchanged()) {
          if (e.stage && /config|rollback/.test(e.stage)) return fail('配置回滚未完成：' + (e.cause || e.stage));
          return pass('当前配置与备份一致，无需回滚', { unchanged: true });
        }
        return pass();
      case 'save-url':
        if (!st.config.sourceSaved) return fail('链接未保存到管理器');
        // 保存的就是同一个链接时管理器不会改写任何字段：仍然是成功。
        return pass('链接未变化，已保存', { unchanged: true });
      case 'scope':
        if (arg === 'off') {
          if (d.scope !== 'off') return fail('接管范围仍为 ' + d.scope);
          if (a.network !== 'down') return fail('接管对象未撤销：network=' + a.network);
          return pass();
        }
        if (arg === 'all') return scopeMet('all');
        if (arg === 'uid-list') return d.scope === 'uid' ? pass() : fail('接管范围仍为 ' + d.scope);
        if (arg === 'exclude') {
          if (d.scope === 'all') return scopeMet('all');          // 排除列表为空 → 管理器切到全部应用
          if (d.scope !== 'exclude') return fail('接管范围仍为 ' + d.scope);
          return scopeMet('exclude', (d.uids || []).length);
        }
        return { met: true, skipped: true, reason: '', stage: '', cause: '', hint: '' };
      case 'scope-apps': {
        // arg: "<base64url>[ exclude]"，与 buildCommand 构造的命令一致。
        var scopeParts = String(arg === undefined || arg === null ? '' : arg).split(' ');
        var want = expectedUidsFromArg(scopeParts[0]);
        if (!want) return { met: true, skipped: true, reason: '', stage: '', cause: '', hint: '' };
        if (scopeParts[1] === 'exclude') {
          if (!want.length) return d.scope === 'all' ? pass() : fail('接管范围仍为 ' + d.scope);
          if (d.scope !== 'exclude') return fail('接管范围仍为 ' + d.scope);
          if (!sameUids(d.uids, want)) return fail('已排除 UID 与所选应用不一致');
          return scopeMet('exclude', want.length);
        }
        if (!want.length) return d.scope === 'off' ? pass() : fail('接管范围仍为 ' + d.scope);
        if (d.scope !== 'uid') return fail('接管范围仍为 ' + d.scope);
        if (!sameUids(d.uids, want)) return fail('已接管 UID 与所选应用不一致');
        return scopeMet('uid', want.length);
      }
      case 'tether':
        return d.tether === on ? pass() : fail('热点 / USB 共享仍为' + (d.tether ? '开启' : '关闭'));
      case 'core-install':
        // 安装时管理器会安全重载核心：安装前在运行的服务必须重新回到运行态才算达成。
        if (before && before.running && a.core !== 'running') return fail('新核心未进入运行状态（' + a.core + '）');
        return pass();
      case 'mode': {
        var wantMode = arg === 'hybrid' ? 'hybrid' : MODE_DEFAULT;
        if (d.mode !== wantMode) return fail('透明代理模式仍为' + (MODE_LABELS[d.mode] || d.mode));
        return pass();
      }
      case 'autostart':
        return d.autostart === on ? pass() : fail('开机自启仍为' + (d.autostart ? '开启' : '关闭'));
      case 'auto-update':
        return d.autoUpdate === on ? pass() : fail('自动更新仍为' + (d.autoUpdate ? '开启' : '关闭'));
      case 'auto-update-interval': {
        var wantMin = arg && String(arg).indexOf('set:') === 0 ? Number(String(arg).slice(4)) : NaN;
        if (!Number.isFinite(wantMin)) return { met: true, skipped: true, reason: '', stage: '', cause: '', hint: '' };
        return d.autoUpdateInterval === wantMin
          ? pass()
          : fail('自动更新间隔仍为 ' + d.autoUpdateInterval + ' 分钟');
      }
      case 'panel':
        if (d.panel !== on) return fail('面板开关仍为' + (d.panel ? '开启' : '关闭'));
        // 管理器给出 actual.panel 时必须与实际一致；未提供时不猜测。
        if (a.panel === null || a.panel === undefined) return pass();
        if (a.panel !== on) return fail('面板控制接口实际状态仍为' + (a.panel ? '开启' : '关闭'));
        return pass();
      default:
        // 只读类操作（config-check / core-check）没有状态预期，由命令返回码与随后的只读读取判定。
        return { met: true, skipped: true, reason: '', stage: '', cause: '', hint: '' };
    }
  }

  /* packApps/unpackApps：UI 需要持久化包名与 Android 用户（UID 由系统核对，不手改）。 */
  function packApps(apps) {
    var out = [], seen = {};
    (apps || []).forEach(function (a) {
      var pkg = a && typeof a.package === 'string' ? a.package : '';
      if (!/^[A-Za-z0-9_.]{2,120}$/.test(pkg)) return;
      var user = Math.trunc(Number(a.user === undefined || a.user === null ? 0 : a.user));
      if (!Number.isFinite(user) || user < 0) user = 0;
      var uid = Math.trunc(Number(a.uid));
      if (!Number.isFinite(uid) || uid <= 0) return;
      var key = pkg + '@' + user;
      if (seen[key]) return;
      seen[key] = 1;
      out.push({ package: pkg, uid: uid, user: user });
    });
    return out;
  }
  function unpackApps(text) {
    var arr = text;
    if (typeof text === 'string') { try { arr = JSON.parse(text); } catch (e) { arr = null; } }
    return Array.isArray(arr) ? packApps(arr) : [];
  }
  /* recheckApps(selected, discovered)：应用前用系统当前列表按 package + Android
   * 用户重新核对 UID。包名与用户是唯一依据：
   *   - 命中且 UID 未变 → 可用；
   *   - 命中但 UID 变了 → 记入 changed，用系统当前 UID，等用户确认；
   *   - 找不到（应用被卸载、换了用户）→ 记入 missing 并拦下，绝不沿用旧 UID；
   *   - 该 UID 同时属于其它包（sharedUserId）→ 记入 shared 并拦下，不擅自接管。
   * apps 只包含可安全发送的条目，blocked 记录被拦下的条目与原因；
   * discovered 为 null（设备没有包列表接口）时不做猜测，原样返回并置 checked=false。 */
  function recheckApps(selected, discovered) {
    var list = Array.isArray(discovered) ? discovered : null;
    var base = packApps(selected);
    var out = { apps: [], changed: [], missing: [], shared: [], blocked: [], checked: !!list };
    if (!list) { out.apps = base.slice(); return out; }
    var uidCount = {};
    list.forEach(function (it) {
      var uid = it ? Math.trunc(Number(it.uid)) : 0;
      if (uid > 0) uidCount[uid] = (uidCount[uid] || 0) + 1;
    });
    var taken = {};
    base.forEach(function (a) {
      var hit = null;
      for (var i = 0; i < list.length; i++) {
        var it = list[i];
        if (it && it.package === a.package && Number(it.user || 0) === a.user) { hit = it; break; }
      }
      if (!hit) {
        out.missing.push(a.package);
        out.blocked.push({ package: a.package, user: a.user, uid: a.uid, reason: 'missing' });
        return;
      }
      var uid = Math.trunc(Number(hit.uid));
      if (!(uid > 0) || (uidCount[uid] || 0) > 1 || taken[uid]) {
        out.shared.push(a.package);
        out.blocked.push({ package: a.package, user: a.user, uid: uid > 0 ? uid : a.uid, reason: 'shared' });
        return;
      }
      taken[uid] = a.package;
      if (uid !== a.uid) out.changed.push({ package: a.package, user: a.user, from: a.uid, to: uid });
      out.apps.push({ package: a.package, uid: uid, user: a.user });
    });
    return out;
  }

  root.NSB = {
    SB: SB, SB_DIR: SB_DIR, PANEL_URL: PANEL_URL, CORE_PATH: CORE_PATH, UI_PATH: UI_PATH,
    SCALE_MIN: SCALE_MIN, SCALE_MAX: SCALE_MAX, SCALE_STEP: SCALE_STEP, SCALE_DEFAULT: SCALE_DEFAULT,
    UPDATE_MIN: UPDATE_MIN, UPDATE_MAX: UPDATE_MAX, UPDATE_DEFAULT: UPDATE_DEFAULT,
    MODE_DEFAULT: MODE_DEFAULT, MODE_LABELS: MODE_LABELS, normalizeMode: normalizeMode,
    normalizeUpdateInterval: normalizeUpdateInterval,
    checkUpdateInterval: checkUpdateInterval,
    VERBS: VERBS, RE: RE, COMMAND_SAFE: COMMAND_SAFE,
    buildCommand: buildCommand, invoke: invoke, queue: enqueue, bus: bus,
    capabilities: capabilities, probeApps: probeApps, parseManualApps: parseManualApps, normalizePackage: normalizePackage, iconUrl: iconUrl,
    b64urlEncode: b64urlEncode, b64urlDecode: b64urlDecode, encodeApps: encodeApps,
    parseKV: parseKV, parseError: parseError, parseStatus: parseStatus, parseDoctor: parseDoctor, parseLogs: parseLogs,
    parseProbe: parseProbe, parseCoreList: parseCoreList, CORE_KINDS: CORE_KINDS,
    deriveView: deriveView, scopeLabelOf: scopeLabelOf, statusSummaryText: statusSummaryText,
    toast: toast, openExternal: openExternal, normalizeScale: normalizeScale,
    coreState: coreState, configState: configState, CORE_LABELS: CORE_LABELS, CONFIG_HEADINGS: CONFIG_HEADINGS,
    snapStatus: snapStatus, verifyOutcome: verifyOutcome, sameUids: sameUids,
    packApps: packApps, unpackApps: unpackApps, recheckApps: recheckApps,
    isLate: function (opId) { return Object.prototype.hasOwnProperty.call(LATE, opId); },
    _reset: function () {
      seq = 0; chain = Promise.resolve(); LATE = {};
      bus.inflight = null; bus.lateDiscarded = 0; bus.latePending = 0; bus.total = 0;
    }
  };
})(typeof window !== 'undefined' ? window : globalThis);
