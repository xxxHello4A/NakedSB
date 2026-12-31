/* NakedSB WebUI · 真实数据层（Miuix 风格视觉）
 * 所有状态来自 `sb status --json` / `sb doctor --json`，所有操作走 NSB.invoke 白名单命令。
 * 不使用 innerHTML 拼接不可信值：所有动态文本先经 esc()。
 */
(function () {
  'use strict';

  var B = window.NSB;
  var APP_VERSION = '0.3.11';
  var $ = function (id) { return document.getElementById(id); };
  var icon = function (name, cls) { return '<svg class="ph ' + (cls || '') + '" aria-hidden="true"><use href="#i-' + name + '"></use></svg>'; };
  /* spinnerRing：纯 CSS 圆环旋转器（border + border-radius + rotate），不再用 <svg><use> 的 SVG 旋转。
   * Android WebView 会把带 <use> 阴影树 / overflow:visible 的 SVG 旋转降级到主线程，ksu.exec 阻塞期间定格；
   * 纯边框圆环的 transform 动画稳定留在 GPU 合成线程。cls: '' 按钮 18px / 'sm' 小号 14px / 'lg' 状态主卡 46px。 */
  var spinnerRing = function (cls) { return '<span class="spinner-ring' + (cls ? ' ' + cls : '') + '" aria-hidden="true"></span>'; };
  var esc = function (s) {
    return String(s === null || s === undefined ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  };

  var SCALE_KEY = 'nakedSB.uiScale';
  var APPS_KEY = 'nakedSB.scopeApps';   // 只保存包名与 Android 用户，UID 由系统重新核对
  var SCALE_MIN = B.SCALE_MIN, SCALE_MAX = B.SCALE_MAX, SCALE_STEP = B.SCALE_STEP, SCALE_DEFAULT = B.SCALE_DEFAULT;
  var UPDATE_MIN = B.UPDATE_MIN, UPDATE_MAX = B.UPDATE_MAX, UPDATE_DEFAULT = B.UPDATE_DEFAULT;
  var TABS = [
    { title: '首页', icon: 'house-fill' },
    { title: '配置', icon: 'sliders-horizontal-fill' },
    { title: '日志', icon: 'scroll-fill' },
    { title: '设置', icon: 'gear-six-fill' }
  ];
  var LOG_TABS = [{ key: 'core', label: '核心' }, { key: 'service', label: '管理' }, { key: 'net', label: '网络' }];
  var LEVELS = { all: '全部级别', error: '错误', warn: '警告', info: '信息', debug: '调试' };
  var TONES = ['blue', 'green', 'orange', 'red', 'purple', 'teal'];
  var LOG_POLL_MS = 5000;

  // ── 全局状态 ────────────────────────────────
  var tab = 0;
  var st = null;                 // parseStatus 结果
  var statusLoaded = false;
  var statusError = '';
  // core.ok = 可用（文件存在 + 架构兼容 + 可执行）；core.pending = 版本尚未检测出来。
  var core = { loaded: false, ok: false, pending: false, state: '', label: '', version: '', checkVersion: '', checkNote: '', info: null, error: null };
  var cfg = { loaded: false, ok: false, summary: null, error: null };
  var doctor = null;
  var busy = '';                 // 当前操作 kind
  var busyTarget = '';           // 弹层里正在提交的目标项（如 scope:all / mode:hybrid），用于让该行显示加载态
  var transient = null;          // { kind } 写操作进行中，用于 启动中/停止中
  var updateStage = null;        // 更新四步的本地进度
  var intervalDraft = null;      // 配置页自动更新间隔输入的草稿：忙态重绘后仍保留用户输入，失败可直接重试
  // pick：应用选择器的用途 —— uid（接管所选应用）或 exclude（排除所选应用）。
  var apps = { mode: 'idle', pick: 'uid', list: [], reason: '', manual: '', dropped: 0, selected: [], query: '', persisted: loadSavedApps() };
  // probe：按需连通测试（只在用户点击“开始连通测试”时读取，不自动轮询）。
  var probe = { loading: false, data: null, error: '' };
  // corePick：本地核心安装区（候选来自 core-list，只读扫描）。
  var corePick = { loaded: false, loading: false, items: [], skipped: [], dirs: [], error: '', index: -1, sha: '' };
  var logs = { cat: 'core', level: 'all', query: '', follow: true, data: { core: [], service: [], net: [] }, loaded: { core: false, service: false, net: false }, error: '', fresh: false, tokens: { core: 0, service: 0, net: 0 } };
  var secret = { value: '', visible: false, until: 0, timer: 0, token: 0, preload: '', preloadPromise: null, preloadToken: 0, preloadTimer: 0 };
  var overlay = null, confirmCallback = null, confirmCancel = null, focusBefore = null;
  var toastTimer = 0, logTimer = 0, scaleReportTimer = 0;
  var dark = false;
  var uiScale = loadScaleCache();
  var scaleDrag = null;
  var readonly = !B.capabilities().ksu;
  // 闪屏抑制：只有切换 tab 才播放 view-enter；只有首页状态真正变化才播放徽章动画；
  // 弹层内容未变化时不重建 DOM（保留滚动位置与输入内容）。
  var enterNext = false;
  var heroState = '';
  var sheetHtml = '';
  // 写操作后的状态对账：service.busy / unknown 时以 400ms 间隔最多重读 4 次 status。
  var RECONCILE_DELAY = 400, RECONCILE_MAX = 4;
  // ── 横向 Pager 与手势头 ──────────────────────
  var PAGES = 4;                 // 首页 / 配置 / 日志 / 设置：4 页常驻在 .pager-track 里
  var PAGER_MS = 260;            // 回弹过渡时长（落定时按剩余位移与速度动态计算，见 pagerDuration）
  var EASE_IOS = 'cubic-bezier(.32,.72,0,1)';   // 与 CSS .sheet-panel 进场曲线一致：起步顺接手指、尾段柔和长减速
  var PAGER_LOCK_PX = 8;         // 方向锁定：位移超过 8px 才判定横/纵
  var PAGER_LOCK_RATIO = 1.2;    // |dx| > |dy|*1.2 才进入横向翻页
  var PAGER_DIST_RATIO = 0.25;   // 松手切页：位移超过屏宽 25%
  var PAGER_VELOCITY = 0.45;     // 松手切页：横向速度超过 0.45 px/ms
  var PAGER_RUBBER = 0.28;       // 首尾越界橡皮筋阻尼
  var SHEET_DIS_DIST = 110;      // 下拉关闭：最大距离阈值（px）
  var SHEET_DIS_RATIO = 0.28;    // 下拉关闭：面板高度占比阈值
  var SHEET_DIS_VEL = 0.5;       // 下拉关闭：下滑速度阈值（px/ms）
  var SHEET_START_PX = 4;        // 下拉起手容差（小于它不跟手，避免轻点误动）
  var SHEET_BACK_MS = 380;       // 回弹过渡
  var SHEET_OUT_MS = 280;        // 滑出过渡
  var pageSeq = [];              // 每页最近一次渲染对应的 renderSeq（按需重绘用）
  var renderSeq = 0;
  var clickGuard = 0;            // 横滑后短暂屏蔽浏览器补发的合成 click，避免误触行内按钮
  var PAGER_CLICK_GUARD = 100;   // 300ms → 100ms：横滑过程已 preventDefault，切页后马上点开关不该被吞
  var sheetToken = 0;            // 弹层过渡令牌：新的手势/关闭会使旧定时器失效
  var sheetDrag = null;          // 弹层下拉手势状态
  var pagerTouch = null;         // 横滑手势状态

  // ── 小工具 ──────────────────────────────────
  function pad(n) { return String(n).padStart(2, '0'); }
  function fmtTime(sec) {
    if (!sec) return '—';
    var d = new Date(sec * 1000);
    return pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
  }
  function toneOf(text) {
    var h = 0;
    for (var i = 0; i < text.length; i++) h = (h * 31 + text.charCodeAt(i)) % 9973;
    return TONES[h % TONES.length];
  }
  // 自动更新间隔（分钟）→ 便于阅读的文案，如 1440 → "1 天（1440 分钟）"。
  function fmtInterval(mins) {
    var m = B.normalizeUpdateInterval(mins);
    if (m % 1440 === 0) return (m / 1440) + ' 天（' + m + ' 分钟）';
    if (m % 60 === 0) return (m / 60) + ' 小时（' + m + ' 分钟）';
    return m + ' 分钟';
  }
  /* writeClipboard：只写系统剪贴板。首选 navigator.clipboard，
   * 不可用时退回一次性离屏 textarea + execCommand('copy')，用完立即清空并移除。
   * 全程不经过 URL、不写日志、不写本地缓存，也不把内容留在页面上。 */
  function legacyCopy(text) {
    try {
      if (!document.body || typeof document.execCommand !== 'function' || typeof document.createElement !== 'function') return false;
      var ta = document.createElement('textarea');
      ta.value = String(text);
      ta.setAttribute('readonly', '');
      ta.setAttribute('aria-hidden', 'true');
      ta.style.position = 'fixed';
      ta.style.top = '-1000px';
      ta.style.left = '-1000px';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      var ok = false;
      try {
        ta.focus();
        ta.select();
        if (typeof ta.setSelectionRange === 'function') ta.setSelectionRange(0, ta.value.length);
        ok = document.execCommand('copy') === true;
      } catch (e) { ok = false; }
      ta.value = '';
      if (ta.parentNode && typeof ta.parentNode.removeChild === 'function') ta.parentNode.removeChild(ta);
      else if (typeof ta.remove === 'function') ta.remove();
      return ok;
    } catch (e) { return false; }
  }
  function writeClipboard(text) {
    var value = String(text === null || text === undefined ? '' : text);
    if (!value) return Promise.resolve(false);
    var primary = new Promise(function (resolve) {
      var cb = navigator && navigator.clipboard;
      if (!cb || typeof cb.writeText !== 'function') { resolve(false); return; }
      try {
        cb.writeText(value).then(function () { resolve(true); }, function () { resolve(false); });
      } catch (e) { resolve(false); }
    });
    return primary.then(function (ok) { return ok || legacyCopy(value); });
  }
  function copyText(text) {
    if (!text) { showToast('没有可复制的内容'); return; }
    writeClipboard(text).then(function (ok) {
      if (ok) { showToast('已复制'); return; }
      // 仅日志、路径等非密钥内容允许回落到手动复制的文本弹层。
      openSheet('copy', { text: text });
    });
  }
  /* afterPaint：先让浏览器把当前帧（忙碌态动画）画到屏幕上，再执行会阻塞 JS 线程的 ksu.exec()。
   * 微任务里直接调用 ksu.exec 会在首帧绘制前同步跨进 Java 层，动画要等命令返回才开始动。
   * 单次 rAF 只保证「下一帧的绘制时机」，旋转图标仍可能定格在首帧；连续两次 rAF 才确认首帧已经
   * 提交上屏，动画从第一帧就开始转。无 requestAnimationFrame 的环境（Node 单测）降级为 setTimeout(0)。 */
  function afterPaint() {
    return new Promise(function (resolve) {
      if (typeof requestAnimationFrame !== 'function') { setTimeout(resolve, 0); return; }
      requestAnimationFrame(function () {
        requestAnimationFrame(function () { setTimeout(resolve, 0); });
      });
    });
  }
  function showToast(msg, ms) {
    var t = $('toast');
    if (!t) return;
    clearTimeout(toastTimer);
    t.textContent = msg;
    t.hidden = false;
    var hold = typeof ms === 'number' && ms > 0 ? ms : 2900;
    toastTimer = setTimeout(function () { t.hidden = true; }, hold);
  }
  // errText 把 stage / cause / hint 串成一行，写操作失败时必须都可见。
  function errText(err, fallback) {
    if (!err) return fallback || '';
    var head = [err.stage || '', err.cause || ''].filter(Boolean).join(' · ');
    var out = head || fallback || '';
    if (err.hint) out += (out ? ' — ' : '') + err.hint;
    return out;
  }
  function verdictText(v) {
    if (!v) return '操作未生效';
    var out = '未生效：' + (v.reason || '状态未达到预期');
    var detail = errText({ stage: v.stage, cause: v.cause, hint: v.hint });
    if (detail) out += ' · ' + detail;
    return out;
  }
  function hideToast() { clearTimeout(toastTimer); $('toast').hidden = true; }

  // ── 界面缩放（本地缓存即时 + sb ui-scale set 持久化） ──
  function loadScaleCache() {
    try { return B.normalizeScale(localStorage.getItem(SCALE_KEY)); } catch (e) { return SCALE_DEFAULT; }
  }
  function saveScaleCache() {
    try { localStorage.setItem(SCALE_KEY, String(uiScale)); } catch (e) { /* 仅本次会话 */ }
  }
  function updateViewportMetrics() {
    var root = document.documentElement;
    var h = window.innerHeight || root.clientHeight || 0;
    if (!h) return;
    var inv = SCALE_DEFAULT / uiScale;
    root.style.setProperty('--ui-vh', (h * inv).toFixed(2) + 'px');
    root.style.setProperty('--ui-sheet-max', (h * 0.91 * inv).toFixed(2) + 'px');
    root.style.setProperty('--ui-sheet-tall', (h * 0.87 * inv).toFixed(2) + 'px');
    root.style.setProperty('--ui-copy-max', (h * 0.32 * inv).toFixed(2) + 'px');
  }
  function updateScaleVisual(scale) {
    var v = scale === undefined ? uiScale : scale;
    var range = $('ui-scale-range'), slider = $('scale-slider');
    if (!range || !slider) return;
    var readout = $('scale-readout'), reset = $('scale-reset');
    var percent = ((v - SCALE_MIN) / (SCALE_MAX - SCALE_MIN)) * 100;
    slider.style.setProperty('--scale-percent', percent.toFixed(2) + '%');
    Array.prototype.forEach.call(slider.querySelectorAll('.scale-kp'), function (kp) {
      kp.classList.toggle('on', Number(kp.dataset.scale) <= v);
    });
    if (readout) readout.textContent = v + '%';
    if (reset) reset.disabled = v === SCALE_DEFAULT;
    range.value = String(v);
    range.setAttribute('aria-valuetext', v + '%');
  }
  function positionScaleCard(drag) {
    var card = $('appearance-card');
    if (!card || !drag) return;
    var current = uiScale / SCALE_DEFAULT;
    card.style.zoom = String(drag.startScale / current);
    card.style.left = (drag.rect.left / drag.startScale) + 'px';
    card.style.top = (drag.rect.top / drag.startScale) + 'px';
    card.style.width = drag.width + 'px';
  }
  function applyUiScale(scale) {
    uiScale = B.normalizeScale(scale);
    var factor = String(uiScale / SCALE_DEFAULT);
    var root = document.documentElement;
    root.style.setProperty('--ui-scale', factor);
    root.style.zoom = factor;
    updateViewportMetrics();
    if (scaleDrag) positionScaleCard(scaleDrag);
    updateScaleVisual(uiScale);
  }
  function setUiScale(scale, persist) {
    applyUiScale(scale);
    if (persist === false) return;
    saveScaleCache();
    clearTimeout(scaleReportTimer);
    if (readonly) return;
    scaleReportTimer = setTimeout(function () {
      B.invoke('ui-scale', 'set:' + uiScale).then(function (res) {
        if (res && res.ok === false && !res.timedOut) {
          showToast('缩放已本地生效，但未能写入管理器设置');
        }
      });
    }, 450);
  }
  function beginScaleDrag(e) {
    if (e.button !== undefined && e.button !== 0) return;
    var card = $('appearance-card'), slot = $('appearance-slot');
    if (!card || !slot || scaleDrag) return;
    var rect = card.getBoundingClientRect();
    var startScale = uiScale / SCALE_DEFAULT;
    scaleDrag = { rect: { left: rect.left, top: rect.top, width: rect.width, height: rect.height }, startScale: startScale, width: rect.width / startScale, host: null };
    slot.style.height = (rect.height / startScale).toFixed(2) + 'px';
    /* .pager-track 带 transform（will-change: transform 同理），会成为 position: fixed 的包含块。
     * 拖动期间把卡片临时挂到 body 上，left/top 才继续以视口为基准；结束（或被重绘替换）时放回插槽。 */
    if (document.body && typeof document.body.appendChild === 'function' && card.parentNode !== document.body) {
      document.body.appendChild(card);
      scaleDrag.host = card;
    }
    card.classList.add('scale-fixed');
    positionScaleCard(scaleDrag);
  }
  /* syncScaleHost：拖动中设置页被重绘时把 body 上的旧卡片换成新卡片，避免出现两张卡片。 */
  function syncScaleHost(card) {
    if (!scaleDrag || !scaleDrag.host || scaleDrag.host === card) return;
    var old = scaleDrag.host;
    scaleDrag.host = null;
    if (old.parentNode && typeof old.parentNode.removeChild === 'function') old.parentNode.removeChild(old);
    if (document.body && typeof document.body.appendChild === 'function') {
      document.body.appendChild(card);
      scaleDrag.host = card;
    }
  }
  function endScaleDrag() {
    if (!scaleDrag) return;
    var card = $('appearance-card'), slot = $('appearance-slot');
    var host = scaleDrag.host;
    scaleDrag = null;
    if (card) { card.classList.remove('scale-fixed'); card.style.cssText = ''; }
    if (host && host !== card) {          // 拖动期间页面被重绘：摘掉挂在 body 上的旧卡片
      host.classList.remove('scale-fixed');
      host.style.cssText = '';
      if (host.parentNode && host.parentNode !== slot && typeof host.parentNode.removeChild === 'function') host.parentNode.removeChild(host);
    }
    if (slot) {
      slot.style.height = '';
      if (card && card.parentNode !== slot && typeof slot.appendChild === 'function') slot.appendChild(card);
    }
    updateScaleVisual(uiScale);
  }

  // ── 数据读取 ────────────────────────────────
  function refreshStatus() {
    if (readonly) { statusError = '未检测到 Root WebUI 环境'; return Promise.resolve(false); }
    return B.invoke('status').then(function (res) {
      if (res.unavailable) { readonly = true; statusError = '未检测到 Root WebUI 环境'; render(); return false; }
      if (res.timedOut) { statusError = '读取状态超时'; return false; }
      var doc = res.ok ? B.parseStatus(res.stdout) : null;
      if (doc) {
        st = doc; statusLoaded = true; statusError = '';
        return true;
      }
      var err = B.parseError(res.stderr, res.errno);
      statusError = err.cause || '无法读取状态';
      return false;
    });
  }
  /* 核心可用 = 文件存在 + 架构兼容 + 可执行（由 sb core-info 的 Inspect 判定）。
   * 版本只是附带信息：读不到版本时是“待检测”，不是“未安装”。 */
  function refreshCoreInfo() {
    if (readonly) return Promise.resolve();
    return B.invoke('core-info').then(function (res) {
      if (res.unavailable) { readonly = true; return; }
      if (res.timedOut) { core.loaded = true; core.checkNote = '核心检测超时'; return; }
      core.loaded = true;
      var doc = null;
      if (res.ok) {
        try { doc = JSON.parse(res.stdout); } catch (e) { doc = null; }
      }
      var err = res.ok ? null : B.parseError(res.stderr, res.errno);
      var v = B.coreState({ ok: !!res.ok, doc: doc, error: err, checkVersion: core.checkVersion });
      core.ok = v.available;
      core.pending = v.pending;
      core.state = v.state;
      core.label = v.label;
      core.version = v.version;
      core.info = v.info;
      core.error = v.error;
      if (!v.available) core.checkVersion = '';
    });
  }
  function refreshConfigInfo() {
    if (readonly) return Promise.resolve();
    return B.invoke('config-info').then(function (res) {
      if (res.unavailable) { readonly = true; return; }
      if (res.timedOut) {
        // 读不到校验结果不等于校验失败：回落到 status 的 updated_at 判断。
        cfg.loaded = false; cfg.ok = false; cfg.summary = null;
        cfg.error = { stage: 'timeout', cause: '配置检查超时', hint: '' };
        return;
      }
      cfg.loaded = true;
      if (res.ok) {
        var doc = null;
        try { doc = JSON.parse(res.stdout); } catch (e) { doc = null; }
        if (doc && typeof doc === 'object') {
          cfg.ok = doc.struct_ok !== false;
          cfg.summary = doc;
          cfg.error = cfg.ok ? null : { stage: 'config.validate', cause: '配置未通过校验', hint: '检查入站与字段兼容性' };
        } else {
          cfg.ok = false; cfg.summary = null;
          cfg.error = { stage: 'config.info', cause: 'config-info 输出无法解析', hint: '检查入站与字段兼容性' };
        }
      } else {
        cfg.ok = false; cfg.summary = null;
        var err = B.parseError(res.stderr, res.errno);
        cfg.error = { stage: err.stage || 'config', cause: err.cause || '配置检查失败', hint: err.hint || '' };
      }
    });
  }
  /* refreshAll：三份状态并发读取（首屏初始化与手动刷新用）。 */
  function refreshAll() {
    return Promise.all([refreshStatus(), refreshCoreInfo(), refreshConfigInfo()]);
  }
  /* refreshAfterWrite：写操作结束后只重读真正可能变化的那份状态，status 必读（对账依据）。
   * 任何分支都先以 refreshStatus() 回读为准，绝不跳过对账。 */
  var STATUS_ONLY_KINDS = ['autostart', 'auto-update', 'auto-update-interval', 'tether', 'scope', 'scope-apps',
    'mode', 'panel', 'start', 'stop', 'restart', 'recover'];
  var CONFIG_WRITE_KINDS = ['save-url', 'update', 'config-check'];
  var CORE_WRITE_KINDS = ['core-install', 'core-check'];
  function refreshAfterWrite(kind, arg) {
    if (STATUS_ONLY_KINDS.indexOf(kind) >= 0) {
      return refreshStatus().then(function () {
        // 启动/重启后核心版本可能才被读出来：core 仍待检测时补读一次 core-info。
        if ((kind === 'start' || kind === 'restart') && core.pending) return refreshCoreInfo();
      });
    }
    if (CONFIG_WRITE_KINDS.indexOf(kind) >= 0 || (kind === 'rollback' && arg === 'config')) {
      return Promise.all([refreshStatus(), refreshConfigInfo()]);
    }
    if (CORE_WRITE_KINDS.indexOf(kind) >= 0 || (kind === 'rollback' && arg === 'core')) {
      return Promise.all([refreshStatus(), refreshCoreInfo()]);
    }
    return refreshAll();
  }

  // ── 写操作（串行、超时对账、不重放） ──────────────
  var BUSY_TEXT = {
    start: '正在启动…', stop: '正在停止…', restart: '正在重启…', recover: '正在重试接管…',
    update: '正在更新配置…', 'save-url': '正在保存链接…', rollback: '正在回滚…',
    scope: '正在应用接管范围…', 'scope-apps': '正在应用接管范围…', autostart: '正在切换…',
    'auto-update': '正在切换…', 'auto-update-interval': '正在保存更新间隔…', panel: '正在切换…', 'config-check': '正在校验配置…',
    'core-check': '正在检查核心…', 'panel-secret': '正在读取密钥…', doctor: '正在诊断…',
    mode: '正在切换模式…', tether: '正在切换热点共享…', probe: '正在测试连通性…',
    'core-list': '正在扫描本地核心…', 'core-install': '正在安装核心…'
  };

  /* verifyPending：写命令返回码 0 之后，管理器可能仍在后台核验接管，
   * status 会给出 health=unknown / actual.network=unknown / error.stage=service.busy。
   * 这种状态既不是成功也不是失败，只能继续只读对账。 */
  function verifyPending(s) {
    if (!s) return true;
    if (s.error && s.error.stage === 'service.busy') return true;
    return s.health === 'unknown' || s.actual.network === 'unknown';
  }
  /* reconcile：只重读 status（绝不重放写命令），400ms 一次，最多 4 次。
   * 拿到稳定态返回 true；仍是未知则返回 false，由调用方显示“等待核验”。 */
  function reconcile(n) {
    n = n || 0;
    if (n >= RECONCILE_MAX || !verifyPending(st)) return Promise.resolve(false);
    return new Promise(function (resolve) {
      setTimeout(function () {
        refreshStatus().then(function () {
          if (!verifyPending(st)) { resolve(true); return; }
          resolve(reconcile(n + 1));
        });
      }, RECONCILE_DELAY);
    });
  }

  function write(kind, verb, arg, opts) {
    opts = opts || {};
    if (readonly) { showToast('只读模式：未检测到 Root WebUI 环境'); return Promise.resolve(null); }
    if (busy) { showToast('请等待当前操作完成'); return Promise.resolve(null); }
    busy = kind;
    busyTarget = opts.target || '';
    if (['start', 'stop', 'restart', 'recover'].indexOf(kind) >= 0) transient = { kind: kind };
    var before = B.snapStatus(st);
    patchBusyUi();
    return afterPaint().then(function () {
      return B.invoke(verb, arg);
    }).then(function (res) {
      if (res.unavailable) { busy = ''; busyTarget = ''; readonly = true; transient = null; render(); showToast('未检测到 Root WebUI 环境'); return null; }
      // busy 一直保持到对账结束：复核期间不接受新的写操作，也不重复发送命令。
      if (res.timedOut) {
        // 超时不等于失败：不重放写命令，只重新对账。
        return refreshAfterWrite(kind, arg).then(reconcile).then(function () {
          busy = '';
          busyTarget = '';
          transient = null;
          if (opts.after) opts.after(null);   // 清掉本地临时进度（如更新四步）
          render();
          if (overlay && overlay.type === 'sheet') renderSheet();
          showToast(verifyPending(st) ? '等待核验：操作结果待确认，已重新读取状态' : '操作结果待确认，已重新核对状态', 6000);
          return null;
        });
      }
      if (!res.ok) {
        var err = B.parseError(res.stderr, res.errno);
        return refreshAfterWrite(kind, arg).then(reconcile).then(function () {
          busy = '';
          busyTarget = '';
          transient = null;
          if (opts.after) opts.after(null);
          render();
          if (overlay && overlay.type === 'sheet') renderSheet();
          showToast(errText(err, '操作失败'), 6000);
          return err;
        });
      }
      // 返回码 0 不等于成功：重新读取 sb status --json 对账，只有 health/actual 达到预期才算成功。
      // beforeRefresh 在重新拉取前应用命令输出里已解析的结果（如 core-check 的 version），
      // 这样随后的 refreshCoreInfo() 就能直接把版本合并进 core 状态，无需再发一次 core-info。
      if (opts.beforeRefresh) opts.beforeRefresh(res);
      return refreshAfterWrite(kind, arg).then(reconcile).then(function () {
        busy = '';
        busyTarget = '';
        transient = null;
        var verdict = B.verifyOutcome(kind, arg, st, before);
        if (verifyPending(st)) {
          // 多次对账后仍未知：既不假绿也不误报红，明确显示“等待核验”。
          if (opts.after) opts.after(null);
          render();
          if (overlay && overlay.type === 'sheet') renderSheet();
          var cause = st && st.error && st.error.cause;
          showToast('等待核验：' + (cause || '管理器仍在复核接管状态') + '，请稍后刷新', 6000);
          return { ok: false, pending: true, mismatched: true, verdict: verdict, stage: verdict.stage, cause: verdict.cause, hint: verdict.hint };
        }
        if (!verdict.met) {
          if (opts.after) opts.after(null);
          render();
          if (overlay && overlay.type === 'sheet') renderSheet();
          showToast(verdictText(verdict), 6000);
          return { ok: false, mismatched: true, verdict: verdict, stage: verdict.stage, cause: verdict.cause, hint: verdict.hint };
        }
        if (opts.after) opts.after(res);
        render();
        if (overlay && overlay.type === 'sheet') renderSheet();
        if (opts.toast) showToast(typeof opts.toast === 'function' ? opts.toast(res, verdict) : opts.toast);
        return res;
      });
    });
  }

  function confirmDialog(o) {
    if (overlay && overlay.type === 'confirm') return;
    if (!overlay) focusBefore = document.activeElement;
    hideToast();
    overlay = { type: 'confirm', danger: !!o.danger };
    confirmCallback = o.onConfirm || null;
    confirmCancel = o.onCancel || null;
    $('confirm-panel').innerHTML = '<h2 id="confirm-title">' + esc(o.title) + '</h2><p id="confirm-message">' + esc(o.message) + '</p>' +
      '<div class="confirm-actions"><button type="button" class="dialog-btn" id="confirm-cancel" data-action="cancelConfirm">取消</button>' +
      '<button type="button" class="dialog-btn ' + (o.danger ? 'danger' : 'primary') + '" id="confirm-ok" data-action="acceptConfirm">' + esc(o.confirmLabel || '确认') + '</button></div>';
    $('scrim').hidden = false;
    $('sheet-panel').hidden = true;
    $('confirm-panel').hidden = false;
    document.documentElement.classList.add('locked');
    var c = $('confirm-cancel');
    if (c) c.focus({ preventScroll: true });
  }
  function cancelConfirm() { var fn = confirmCancel; closeOverlay(); if (fn) fn(); }
  function acceptConfirm() { var fn = confirmCallback; closeOverlay(false); if (fn) fn(); }
  function closeOverlay(restoreFocus) {
    if (!overlay) return;
    overlay = null; confirmCallback = null; confirmCancel = null;
    $('scrim').hidden = true;
    $('sheet-panel').hidden = true;
    $('confirm-panel').hidden = true;
    $('sheet-panel').innerHTML = '';
    sheetHtml = '';
    resetSheetStyle();               // 清掉下拉手势留下的内联 transform / transition / opacity
    document.documentElement.classList.remove('locked');
    stopSecretTimer();
    secret.token++;              // 仍在等待的 panel-secret 结果到达后一律丢弃
    if (busy === 'panel-secret') busy = '';
    secret.value = '';
    secret.visible = false;
    clearPreloadSecret();
    if (restoreFocus !== false && focusBefore && document.contains(focusBefore)) {
      try { focusBefore.focus({ preventScroll: true }); } catch (e) { /* noop */ }
    }
    focusBefore = null;
  }
  function openSheet(kind, extra) {
    if (!overlay) focusBefore = document.activeElement;
    hideToast();
    sheetHtml = '';                 // 新打开的弹层总是重建一次 DOM
    resetSheetStyle();              // 重开时先清掉上一次下拉关闭的残留样式
    overlay = Object.assign({ type: 'sheet', kind: kind }, extra || {});
    renderSheet();
    $('scrim').hidden = false;
    $('sheet-panel').hidden = false;
    $('confirm-panel').hidden = true;
    document.documentElement.classList.add('locked');
    var auto = $('sheet-panel').querySelector('[data-autofocus]') || $('sheet-panel').querySelector('.sheet-close');
    if (auto) auto.focus({ preventScroll: true });
    if (kind === 'panel') preloadSecret();
  }
  function setSheet(kind, extra) {
    if (!overlay) { openSheet(kind, extra); return; }
    if (!sheetDrag) resetSheetStyle();   // 切换弹层内容时清残留；正在下拉跟手时不打断
    overlay = Object.assign({ type: 'sheet', kind: kind }, extra || {});
    renderSheet();
  }

  // ── 状态视图 ────────────────────────────────
  function coreAvailable() { return core.loaded ? core.ok : true; }
  /* configInfo() 统一判定配置状态：首次安装的“未保存/未下载”不是校验失败。 */
  function configInfo() {
    var downloaded = !!(st && st.config.updatedAt > 0);
    if (cfg.loaded && cfg.ok) downloaded = true;
    return B.configState({
      sourceSaved: !!(st && st.config.sourceSaved),
      downloaded: downloaded,
      infoOk: !!(cfg.loaded && cfg.ok),
      error: cfg.error || null,
      summary: cfg.summary || null
    });
  }
  function configAvailable() { return configInfo().available; }
  function coreVersionText() {
    var v = (st && st.core.version) || core.version || '';
    if (v) return v;
    if (core.loaded && core.ok) return '待检测';
    return '—';
  }
  function coreRowValue() {
    if (!core.loaded) return '—';
    if (!core.ok) return core.label || '不可用';
    return core.version || '待检测';
  }
  function viewInfo() {
    if (transient) return B.deriveView(st, transient);
    if (readonly) return { health: 'readonly', tone: 'unknown', icon: 'info-fill', title: '只读模式', subtitle: '请在 KernelSU / SukiSU / APatch 管理器或兼容 WebUI 容器中打开本页面', details: ['当前页面不执行任何命令，不显示推测的运行状态'], hint: '' };
    if (statusError) return { health: 'unknown', tone: 'unknown', icon: 'question-fill', title: '状态未知', subtitle: statusError, details: [], hint: '点击刷新重新读取' };
    if (!statusLoaded || !st) return { health: 'loading', tone: 'busy', icon: 'spinner-gap-fill', spin: true, title: '正在读取', subtitle: '正在读取管理器状态…' };
    var v = B.deriveView(st, null);
    if (v.health === 'stopped') {
      if (!coreAvailable()) {
        var ce = core.error || {};
        return {
          health: 'no_core', tone: 'warn', icon: 'hard-drive-fill',
          title: core.state === 'missing' ? '未安装核心' : '核心不可用',
          subtitle: '请将 Android ARM64 核心放入指定目录',
          details: [ce.cause, ce.hint].filter(Boolean), hint: ''
        };
      }
      if (!configAvailable()) {
        var cv = configInfo();
        if (cv.key === 'invalid') {
          return {
            health: 'no_config', tone: 'warn', icon: 'file-code-fill', title: cv.heading,
            subtitle: errText(cv.error, '配置未通过校验'), details: [],
            hint: '前往配置页恢复上次配置或重新下载'
          };
        }
        return {
          health: 'no_config', tone: 'warn', icon: 'file-text-fill', title: cv.heading,
          subtitle: cv.key === 'pending' ? '链接已保存，可下载并应用' : '前往配置页添加完整配置链接',
          details: [], hint: ''
        };
      }
      // 核心已就位但版本待检测时保持 stopped 视图（不新增状态块，版本信息见信息卡与核心管理）。
    }
    return v;
  }
  function healthLabel(s) {
    var h = s ? s.health : '';
    var map = { ok: '运行正常', core_only: '仅核心运行', stopped: '已停止', degraded: '接管异常', unknown: '状态未知' };
    return map[h] || '状态未知';
  }
  function scopeText() { return st ? B.scopeLabelOf(st) : '未知'; }
  function netText() {
    if (!st || !st.actual.network || st.actual.network === 'unknown') return '未知';
    var map = { up: '已接管', down: '未接管', partial: '部分接管', orphan: '残留规则', unknown: '未知' };
    return (map[st.actual.network] || st.actual.network) + ' · ' + scopeText();
  }
  function coreText() {
    if (!st) return '未知';
    if (st.actual.core === 'running') return '运行中';
    if (st.actual.core === 'unknown') return '未知';
    if (!core.loaded) return '已停止';
    if (!core.ok) return core.label || '不可用';
    return core.pending ? '已停止（版本待检测）' : '已停止';
  }

  /* panelActual：管理器核验到的面板控制接口实际状态（status.actual.panel）。
   * null 表示当前管理器版本未提供该字段——此时只显示“未知”，不拿期望值冒充实际值。 */
  function panelActual() { return st && typeof st.actual.panel === 'boolean' ? st.actual.panel : null; }
  function panelActualText() {
    var p = panelActual();
    if (p === true) return '已开启';
    if (p === false) return '已关闭';
    return '未知';
  }
  function panelMismatchText() {
    var p = panelActual();
    if (!st || p === null || p === !!st.desired.panel) return '';
    return '控制接口实际仍为' + panelActualText() + '（期望' + (st.desired.panel ? '开启' : '关闭') + '）';
  }

  /* 透明代理模式：desired.mode 缺省（旧版管理器或旧状态文档）按 tproxy 处理。
   * 切换只在服务已停止时允许（管理器侧再次强制校验）。 */
  function modeOf() { return st && st.desired.mode === 'hybrid' ? 'hybrid' : (B.MODE_DEFAULT || 'tproxy'); }
  function modeText() { return B.MODE_LABELS[modeOf()] || modeOf(); }
  /* 热点 / USB 共享：真实状态取自 desired.tether（旧版状态文档没有该字段时按关闭处理）。 */
  function tetherOn() { return !!(st && st.desired.tether); }
  function tetherText() { return st ? (tetherOn() ? '已开启' : '已关闭') : '未知'; }
  function tetherSub() {
    if (!st) return '读取状态后可切换';
    if (!tetherOn()) return '让共享热点的设备也经过核心';
    return serviceRunning() ? '已开启，切换后立即重新应用接管' : '已开启，启动服务后生效';
  }
  function serviceRunning() {
    if (!st) return false;
    return st.actual.core === 'running' || !!st.desired.running ||
      st.actual.network === 'up' || st.actual.network === 'partial';
  }

  // ── 通用组件（沿用原型外观与间距） ──────────────
  function button(action, label, ic, variant, disabled) {
    return '<button type="button" class="btn ' + (variant || 'secondary') + '" data-action="' + action + '"' +
      (disabled ? ' disabled' : '') + '>' + (ic === 'spinner-gap-fill' ? spinnerRing('') : (ic ? icon(ic) : '')) + esc(label) + '</button>';
  }
  /* ACTION_BUSY：按钮动作 → 触发它的写操作 kind。
   * 该 kind 正在执行时，按钮原地显示旋转图标 + 进行中文案（保持主色、仅微降透明度）。 */
  var ACTION_BUSY = {
    saveSource: 'save-url', installCore: 'core-install', update: 'update', configCheck: 'config-check',
    rollbackConfig: 'rollback', rollbackCore: 'rollback', recheckCore: 'core-check', runDoctor: 'doctor',
    runProbe: 'probe', revealSecret: 'panel-secret',
    saveAutoInterval: 'auto-update-interval', scanCoreList: 'core-list'
  };
  function pendingButton(action, label, ic, variant, disabled) {
    var kind = ACTION_BUSY[action];
    var active = !!kind && busy === kind;
    return button(action, active ? (BUSY_TEXT[kind] || '正在处理…') : label, active ? 'spinner-gap-fill' : ic,
      (variant || 'secondary') + (active ? ' is-busy' : ''), disabled || active);
  }
  /* 顶部 2.5px 流动细进度条：只在 !!busy 时显示，切到其它页也能看出操作仍在进行。 */
  function syncBusyBar() {
    var bar = $('top-progress');
    if (bar) bar.hidden = !busy;
  }
  /* WRITE_BUSY_KINDS：写操作（含写后回读对账）进行中的 kind。
   * 这类忙态下弹层正在执行写操作，遮罩点击与关闭按钮一律不关闭弹层（防误关、不丢输入）。 */
  var WRITE_BUSY_KINDS = ['start', 'stop', 'restart', 'recover', 'update', 'save-url', 'rollback', 'scope', 'scope-apps',
    'autostart', 'auto-update', 'auto-update-interval', 'panel', 'config-check', 'mode', 'tether', 'core-install', 'core-check'];
  function sheetWriteBusy() {
    return !!busy && WRITE_BUSY_KINDS.indexOf(busy) >= 0;
  }
  /* listRow：o.loading = true 表示该行正在提交写操作 —— 开关滑块内嵌旋转（不提前拨动）、
   * 行本身 disabled + aria-busy，副标题可临时换成进行中文案。 */
  function listRow(o) {
    var loading = !!o.loading;
    var cls = ['list-row', o.icon ? 'has-icon' : '', o.tile ? 'has-tile' : '', o.danger ? 'danger' : ''].filter(Boolean).join(' ');
    var tag = o.action ? 'button' : 'div';
    var attrs = [
      o.action ? 'type="button" data-action="' + esc(o.action) + '"' : '',
      loading ? 'aria-busy="true"' : '',
      (o.disabled || loading) ? 'disabled' : '',
      o.switch !== undefined ? 'role="switch" aria-checked="' + o.switch + '"' : ''
    ].filter(Boolean).join(' ');
    var lead = o.tile
      ? '<span class="tile ' + (o.tone || '') + '">' + icon(o.icon) + '</span>'
      : o.icon ? '<span class="row-icon">' + icon(o.icon) + '</span>' : '';
    var tail = '';
    if (o.switch !== undefined) {
      tail = '<span class="switch' + (o.switch ? ' on' : '') + (loading ? ' loading' : '') + '" aria-hidden="true"></span>';
    } else {
      if (o.value) tail += '<span class="row-value">' + esc(o.value) + '</span>';
      if (o.arrow !== false) tail += '<span class="chev" aria-hidden="true"></span>';
    }
    return '<' + tag + ' class="' + cls + '" ' + attrs + '>' + lead +
      '<span class="row-copy"><span class="row-title">' + esc(o.title) + '</span>' +
      (o.sub ? '<span class="row-sub">' + esc(o.sub) + '</span>' : '') + '</span>' + tail + '</' + tag + '>';
  }
  function group(rows) { return '<div class="group">' + rows.join('') + '</div>'; }
  function pathBox(text, key, label) {
    return '<div class="path-box"><code>' + esc(text) + '</code><button type="button" class="copy-pill" data-action="copy:' + key + '" aria-label="复制' + esc(label || '路径') + '">' + icon('copy-fill') + '复制</button></div>';
  }
  function stateBox(v) {
    if (v.health === 'core_only') return '';
    var sub = String(v.subtitle || '').trim();
    var lines = (v.details || []).map(function (l) { return String(l || '').trim(); }).filter(function (l) { return l && l !== sub; });
    var hint = String(v.hint || '').trim();
    if (hint === sub) hint = '';
    if (!lines.length && !hint) return '';
    return '<div class="state-box">' +
      (lines.length ? '<ul>' + lines.map(function (l) { return '<li>' + esc(l) + '</li>'; }).join('') + '</ul>' : '') +
      (hint ? '<p class="section-note">' + esc(hint) + '</p>' : '') + '</div>';
  }

  // ── 首页 ────────────────────────────────────
  /* viewOpen：只有切换到新 tab 时才带 view-enter，
   * 同一 tab 内的状态刷新不再重放淡入上跳动画（消除整屏闪缩）。 */
  function viewOpen() { return '<div class="view-root' + (enterNext ? ' view-enter' : '') + '">'; }
  /* heroInner：首页状态主卡内容。徽章动画只在核心状态真正切换时播放一次；
   * 忙碌态（tone=busy）不改变签名，因此点按钮不会让徽章缩小再弹回。 */
  function heroInner(v) {
    var key = v.tone === 'busy' ? '' : (v.health + '|' + v.tone + '|' + v.icon);
    var pop = false;
    if (key && key !== heroState) { pop = true; heroState = key; }
    return '<div class="hero-copy"><h2>' + esc(v.title) + '</h2><p>' + esc(v.subtitle) + '</p></div>' +
      '<div class="hero-badge' + (pop ? ' pop' : '') + '">' + (v.spin ? spinnerRing('lg') : icon(v.icon)) + '</div>';
  }
  function heroHtml(v) {
    return '<section class="hero tone-' + v.tone + '" id="hero" aria-label="服务状态">' + heroInner(v) + '</section>';
  }
  function actionsInner(v) {
    var actions = '';
    if (busy) {
      actions = '<div class="control-row"><button type="button" class="btn secondary" disabled>' + spinnerRing('') + esc(BUSY_TEXT[busy] || '正在处理…') + '</button></div>';
    } else if (readonly) {
      actions = '<div class="control-row">' + button('noop', '只读模式', 'info-fill', 'primary', true) + '</div>';
    } else if (v.health === 'loading') {
      actions = '<div class="control-row">' + button('refresh', '重新读取', 'arrow-clockwise-fill', 'primary') + '</div>';
    } else if (v.health === 'no_core') {
      actions = '<div class="control-row">' + button('coreSheet', '查看安装方法', 'hard-drive-fill', 'primary') + '</div>';
    } else if (v.health === 'no_config') {
      actions = '<div class="control-row">' + button('goConfig', '前往配置', 'file-code-fill', 'primary') + '</div>';
    } else if (v.health === 'degraded') {
      actions = '<div class="control-row">' + button('retry', '重试接管', 'shield-check-fill', 'primary') +
        (st && st.actual.core === 'running' ? button('stop', '停止', 'stop-fill', 'secondary restart') : '') + '</div>' +
        '<div class="text-actions"><button type="button" class="text-btn danger" data-action="recover">' + icon('arrow-counter-clockwise-fill') + '恢复系统网络</button></div>';
    } else if (v.health === 'unknown') {
      actions = '<div class="control-row">' + button('refresh', '重新核验', 'arrow-clockwise-fill', 'primary') + '</div>' +
        (st && st.desired.running ? '<div class="text-actions"><button type="button" class="text-btn danger" data-action="recover">' + icon('arrow-counter-clockwise-fill') + '恢复系统网络</button></div>' : '');
    } else if (v.health === 'ok' || v.health === 'core_only') {
      actions = '<div class="control-row">' + button('stop', '停止服务', 'power-fill', 'secondary') + button('restart', '重启', 'arrow-clockwise-fill', 'secondary restart') + '</div>';
    } else {
      actions = '<div class="control-row">' + button('start', '启动服务', 'play-fill', 'primary', !coreAvailable() || !configAvailable()) + '</div>';
    }

    // 核心已就位但版本未检测时，提供“重新检测”（sb core-check + sb core-info）。
    if (core.loaded && core.ok && core.pending && !busy && !readonly && (v.health === 'stopped' || v.health === 'no_config')) {
      actions += '<div class="text-actions"><button type="button" class="text-btn" data-action="recheckCore">' + icon('arrow-clockwise-fill') + '重新检测核心</button></div>';
    }
    return actions;
  }
  /* patchBusyUi：忙态只更新首页主卡与控件区（禁用 + loading），不重建整页 DOM。
   * 节点不可用（非首页、首次渲染、离线测试 DOM）时回退到整页 render()。
   * 已打开的弹层同样同步忙态（按钮转圈 / 单选行加载 / 防误关），并同步顶部细进度条。 */
  function patchBusyUi() {
    var hero = $('hero'), acts = $('home-actions');
    var local = tab === 0 && hero && acts && hero.className && hero.className.indexOf('hero') === 0 &&
      acts.className && acts.className.indexOf('control-wrap') === 0;
    if (!local) { render(); }
    else {
      var v = viewInfo();
      hero.className = 'hero tone-' + v.tone;
      hero.innerHTML = heroInner(v);
      acts.innerHTML = actionsInner(v);
      syncBusyBar();
    }
    if (overlay && overlay.type === 'sheet') renderSheet();
  }
  function renderHome() {
    var v = viewInfo();
    var hero = heroHtml(v);
    var actions = '<div class="control-wrap" id="home-actions">' + actionsInner(v) + '</div>';

    var infoCard = '<section class="card info-card" aria-label="服务信息"><dl>' +
      '<div class="info-row"><dt>核心状态</dt><dd>' + esc(coreText()) + '</dd></div>' +
      '<div class="info-row"><dt>透明接管</dt><dd>' + esc(netText()) + '</dd></div>' +
      '<div class="info-row"><dt>核心版本</dt><dd>' + esc(coreVersionText()) + '</dd></div>' +
      '<div class="info-row"><dt>热点共享</dt><dd>' + esc(tetherText()) + '</dd></div>' +
      '<div class="info-row"><dt>最后核验</dt><dd>' + esc(st ? fmtTime(st.lastVerified) : '—') + '</dd></div>' +
      '</dl></section>';

    var panelSub = !st ? '未知' : !st.desired.panel ? '控制接口已关闭'
      : (panelActual() === false ? '已请求开启，控制接口实际未生效'
        : (st.actual.core === 'running' ? '在浏览器中打开' : '启动服务后可打开'));
    var quick = [listRow({ action: 'panelSheet', icon: 'app-window-fill', tile: true, tone: 'blue', title: '外部面板', sub: panelSub })];
    if (st && st.actual.core === 'running' && st.desired.scope === 'off' && !busy && !readonly) {
      quick.push(listRow({ action: 'scopeSheet', icon: 'sliders-horizontal-fill', tile: true, tone: 'orange', title: '透明接管', sub: '尚未选择接管范围' }));
    }
    if (st && (v.health === 'degraded' || v.health === 'unknown') && !readonly) {
      quick.push(listRow({ action: 'diagSheet', icon: 'pulse-fill', tile: true, tone: 'purple', title: '运行诊断', sub: '查看具体检查项' }));
    }
    return viewOpen() + hero + actions + stateBox(v) + infoCard +
      '<div class="quick-group">' + group(quick) + '</div></div>';
  }

  // ── 配置页 ──────────────────────────────────
  function stageState(v) {
    if (v === '完成' || v === '通过' || v === '已应用') return { icon: 'check-fat-fill', cls: 'done' };
    if (v === '已保存' || v === '已就绪') return { icon: 'check-fat-fill', cls: 'applied' };
    if (v === '失败') return { icon: 'x-fill', cls: 'failed' };
    if (v === '等待' || v === '正在拉取…') return { icon: 'spinner-gap-fill', cls: 'waiting', spin: true };
    return { icon: 'circle-fill', cls: 'idle' };
  }
  function configStages() {
    if (updateStage) return updateStage;
    if (!st && !cfg.loaded) return null;
    var saved = !!(st && st.config.sourceSaved);
    var cv = configInfo();
    var hasCfg = cv.key === 'ready' || cv.key === 'checking';
    var bad = cv.key === 'invalid';
    var applied = !hasCfg ? '未执行' : (st && st.actual.core === 'running' ? '已应用' : '已就绪');
    return [
      ['保存链接', saved ? '已保存' : '未执行'],
      ['下载配置', hasCfg ? '完成' : (bad ? '失败' : '未执行')],
      ['校验配置', hasCfg ? '通过' : (bad ? '失败' : '未执行')],
      ['应用配置', applied]
    ];
  }
  function renderStages() {
    var stages = configStages();
    if (!stages) return '';
    return '<div class="stages" aria-label="配置更新进度">' + stages.map(function (pair) {
      var x = stageState(pair[1]);
      return '<div class="stage-row ' + x.cls + '">' + (x.spin ? spinnerRing('sm') : icon(x.icon)) + '<span>' + esc(pair[0]) + '</span><span class="stage-state">' + esc(pair[1]) + '</span></div>';
    }).join('') + '</div>';
  }
  function renderConfig() {
    var cv = configInfo();
    var sumIcon, sumCls = cv.tone, heading = cv.heading, sub = '', subCls = '';
    var saved = !!(st && st.config.sourceSaved);
    if (cv.key === 'ready') {
      sumIcon = 'check-fat-fill'; sumCls = '';
      var s = cfg.summary || {};
      var bits = [];
      if (s.updated_at) bits.push('更新于 ' + fmtTime(s.updated_at));
      if (s.nodes) bits.push(s.nodes + ' 节点');
      if (st && st.config.lastError) { sub = '上次更新失败：' + st.config.lastError; subCls = 'bad-text'; }
      else sub = bits.join(' · ') || '配置已通过校验';
    } else if (cv.key === 'invalid') {
      sumIcon = 'file-code-fill'; sumCls = 'bad';
      sub = errText(cv.error, '请检查入站设置或恢复上次配置'); subCls = 'bad-text';
    } else if (cv.key === 'pending') {
      sumIcon = 'cloud-arrow-down-fill'; sumCls = 'warn'; sub = '链接已保存，尚未下载';
    } else if (cv.key === 'checking') {
      sumIcon = 'file-code-fill'; sumCls = 'warn'; sub = errText(cv.error, '已下载，等待校验结果');
    } else {
      sumIcon = 'file-text-fill'; sumCls = 'off'; sub = '添加 Sub-Store 生成的完整配置链接';
    }
    var sum = '<section class="summary-card" aria-label="配置状态">' +
      '<div class="summary-head"><span class="summary-icon ' + sumCls + '">' + icon(sumIcon) + '</span>' +
      '<div class="summary-copy"><h2>' + esc(heading) + '</h2><p class="' + subCls + '">' + esc(sub) + '</p></div></div>' +
      renderStages() +
      (busy === 'update' ? '<p class="stage-hint">正在从远程拉取并校验配置，视网络可能需要数秒…</p>' : '') +
      '</section>';

    var primaryLabel = saved ? '下载并应用' : '添加配置链接';
    var primaryAction = saved ? 'update' : 'sourceSheet';
    var primaryIcon = saved ? 'cloud-arrow-down-fill' : 'link-fill';
    var remoteText = st ? (st.config.remote || (st.config.sourceSaved ? '已保存（未显示）' : '未设置')) : '未知';
    var autoOn = !!(st && st.desired.autoUpdate);
    var autoMins = st ? st.desired.autoUpdateInterval : UPDATE_DEFAULT;
    var autoInput = intervalDraft === null ? String(autoMins) : intervalDraft;
    var autoBusy = busy === 'auto-update';
    var autoSub = autoOn
      ? '服务运行时每 ' + fmtInterval(autoMins) + ' 检查更新'
      : '服务运行时按设定间隔自动检查配置更新';
    var intervalRow = autoOn
      ? '<div class="interval-box">' +
          '<label class="interval-label" for="auto-interval-input">自动更新间隔（分钟）</label>' +
          '<div class="interval-control">' +
            '<input class="interval-input" id="auto-interval-input" type="number" inputmode="numeric" ' +
              'min="' + UPDATE_MIN + '" max="' + UPDATE_MAX + '" step="1" value="' + esc(autoInput) + '"' + (readonly || !!busy ? ' disabled' : '') + '>' +
            '<button class="btn-inline' + (busy === 'auto-update-interval' ? ' is-busy' : '') + '" type="button" data-action="saveAutoInterval"' + (readonly || !!busy ? ' disabled' : '') + '>' +
              (busy === 'auto-update-interval' ? spinnerRing('sm') + '正在保存…' : '保存') + '</button>' +
          '</div>' +
          '<div class="interval-presets">' +
            [60, 360, 720, 1440].map(function (v) {
              var label = v === 60 ? '60 分钟' : (v / 60) + ' 小时';
              // 按输入草稿判定高亮：保存期间 busy 重绘时后端仍是旧值，用 autoMins 会先闪回旧时间。
              var active = String(v) === String(autoInput).trim() ? ' active' : '';
              return '<button class="chip' + active + '" type="button" data-action="pickAutoInterval" data-val="' + v + '"' + (readonly || !!busy ? ' disabled' : '') + '>' + label + '</button>';
            }).join('') +
          '</div>' +
          '<p class="interval-hint">最低值为 ' + UPDATE_MIN + '</p>' +
        '</div>'
      : '';
    var menu = group([
      listRow({ action: 'sourceSheet', icon: 'link-fill', title: '配置链接', sub: remoteText, disabled: readonly || !!busy }),
      listRow({ action: 'toggleAuto', icon: 'clock-fill', title: '自动更新', sub: autoBusy ? '正在切换…' : autoSub, switch: autoOn, loading: autoBusy, disabled: readonly || !!busy }),
      intervalRow
    ].filter(Boolean));
    var local = group([
      listRow({ action: 'configCheck', icon: 'list-checks-fill', title: '校验当前配置', sub: '检查入站与字段兼容性', disabled: readonly || !!busy }),
      listRow({ action: 'rollbackConfig', icon: 'arrow-counter-clockwise-fill', title: '恢复上次配置', sub: '恢复上一份可用配置', disabled: readonly || !!busy })
    ]);
    var note = !coreAvailable() ? '<div class="inline-note">' + icon('warning-circle-fill') + '<div><strong>需要核心</strong>：先放置 Android ARM64 核心，配置才能完成校验与应用。</div></div>' : '';
    return viewOpen() + sum +
      '<div class="update-row">' + pendingButton(primaryAction, primaryLabel, primaryIcon, 'primary', !!busy || readonly) + '</div>' +
      note +
      '<div class="section-label">Sub-Store</div>' + menu +
      '<div class="section-label">本地配置</div>' + local +
      '</div>';
  }

  // ── 日志页 ──────────────────────────────────
  function visibleLogs() {
    var list = logs.data[logs.cat] || [];
    var q = logs.query.trim().toLowerCase();
    return list.filter(function (e) {
      if (logs.level !== 'all' && e.level !== logs.level) return false;
      return !q || (e.msg + ' ' + e.level).toLowerCase().indexOf(q) >= 0;
    });
  }
  function logEntry(e) {
    return '<div class="log-entry"><div class="log-meta"><span class="log-time">' + esc(e.time || '') + '</span>' +
      '<span class="log-level ' + esc(e.level || 'info') + '">' + esc((e.level || 'log').toUpperCase()) + '</span></div>' +
      '<p class="log-msg">' + esc(e.msg) + '</p></div>';
  }
  function drawLogList() {
    var box = $('log-list');
    if (!box) return;
    var list = visibleLogs();
    if (logs.error) {
      box.innerHTML = '<div class="log-empty-state">' + icon('warning-circle-fill') + '<strong>无法读取日志</strong><span>' + esc(logs.error) + '</span></div>';
    } else if (list.length) {
      box.innerHTML = list.map(logEntry).join('');
    } else {
      var filtered = logs.query.trim() || logs.level !== 'all';
      box.innerHTML = '<div class="log-empty-state">' + icon('scroll-fill') + '<strong>' + (filtered ? '没有匹配的日志' : '暂无日志') + '</strong><span>' +
        (filtered ? '尝试调整搜索内容或级别' : (readonly ? '只读模式下不读取日志' : '服务产生日志后会显示在这里')) + '</span></div>';
    }
    Array.prototype.forEach.call(document.querySelectorAll('[data-log-action]'), function (el) {
      var a = el.dataset.logAction;
      if (a === 'copy' || a === 'clear') el.disabled = !list.length;
    });
    if (logs.follow) box.scrollTop = box.scrollHeight;
  }
  function renderLogs() {
    return viewOpen() +
      '<div class="segmented" role="tablist" aria-label="日志类型">' + LOG_TABS.map(function (t) {
        var active = logs.cat === t.key;
        return '<button type="button" class="seg-btn ' + (active ? 'active' : '') + '" role="tab" aria-selected="' + active + '" data-log-cat="' + t.key + '">' + t.label + '</button>';
      }).join('') + '</div>' +
      '<label class="search-field">' + icon('magnifying-glass-fill') + '<input id="log-search" type="search" placeholder="搜索日志" autocomplete="off" spellcheck="false" maxlength="80" aria-label="搜索日志"></label>' +
      '<div class="log-tools"><div class="log-filter-group">' +
      '<select id="log-level" class="level-select" aria-label="日志级别">' + Object.keys(LEVELS).map(function (k) {
        return '<option value="' + k + '"' + (k === logs.level ? ' selected' : '') + '>' + LEVELS[k] + '</option>';
      }).join('') + '</select>' +
      '<button type="button" class="chip-btn ' + (logs.follow ? 'active' : '') + '" data-log-action="follow" aria-pressed="' + logs.follow + '">' + icon(logs.follow ? 'check-fill' : 'caret-right-fill') + '跟随</button>' +
      '</div><div class="log-action-group">' +
      '<button type="button" class="chip-btn" data-log-action="copy">' + icon('copy-fill') + '复制</button>' +
      '<button type="button" class="chip-btn" data-log-action="clear">' + icon('trash-fill') + '清空</button>' +
      '</div></div>' +
      '<section class="log-list" id="log-list" aria-live="off"></section>' +
      '<p class="section-note">仅在当前页面刷新日志。</p>' +
      '</div>';
  }
  function loadLogs(force) {
    if (readonly) return Promise.resolve();
    // 只在日志页可见时读取：离开页面或页面不可见立即停止。
    if (tab !== 2 || document.hidden) return Promise.resolve();
    var cat = logs.cat;
    if (!force && logs.loaded[cat] && logs.fresh) { drawLogList(); return Promise.resolve(); }
    var arg = { category: cat, tail: 200 };
    if (logs.level !== 'all') arg.level = logs.level;
    // 每次读取带一个序号：只有最新一次的结果能写入，迟到的旧结果按序号丢弃。
    var token = (logs.tokens[cat] = (logs.tokens[cat] || 0) + 1);
    return B.invoke('logs', arg).then(function (res) {
      if (token !== logs.tokens[cat]) return;                              // 已有更新的读取：丢弃过期结果
      if (tab !== 2 || document.hidden || logs.cat !== cat) return;        // 结果到达时已离开/不可见/切换分类：丢弃
      if (res.timedOut) { logs.error = '读取日志超时'; drawLogList(); return; }
      if (!res.ok) { logs.error = B.parseError(res.stderr, res.errno).cause || '读取日志失败'; drawLogList(); return; }
      logs.error = '';
      logs.data[cat] = B.parseLogs(res.stdout);
      logs.loaded[cat] = true;
      logs.fresh = true;
      drawLogList();
    });
  }
  function startLogPolling() {
    stopLogPolling();
    if (readonly || tab !== 2 || document.hidden) return;
    logTimer = setInterval(function () {
      if (tab !== 2 || document.hidden || busy) return;
      loadLogs(true);
    }, LOG_POLL_MS);
  }
  function stopLogPolling() { if (logTimer) { clearInterval(logTimer); logTimer = 0; } }

  // ── 设置页 ──────────────────────────────────
  function renderAppearance() {
    var points = [80, 90, 100, 110, 120];
    return '<div class="section-label">外观</div>' +
      '<div class="appearance-slot" id="appearance-slot">' +
      '<section class="appearance-card" id="appearance-card" aria-labelledby="scale-title">' +
      '<div class="appearance-head"><span class="row-icon">' + icon('text-aa-fill') + '</span>' +
      '<span class="row-copy"><span class="row-title" id="scale-title">界面缩放</span><span class="row-sub">同时调整文字、图标、间距与弹窗</span></span>' +
      '<output class="row-value scale-readout" id="scale-readout" for="ui-scale-range">' + uiScale + '%</output></div>' +
      '<div class="scale-control"><div class="scale-slider" id="scale-slider" style="--scale-percent: ' + (((uiScale - SCALE_MIN) / (SCALE_MAX - SCALE_MIN)) * 100).toFixed(2) + '%">' +
      '<div class="scale-track" aria-hidden="true"><div class="scale-rail"><div class="scale-progress" id="scale-progress"></div>' +
      points.map(function (v) {
        return '<span class="scale-kp" data-scale="' + v + '" style="--kp-pos: ' + (((v - SCALE_MIN) / (SCALE_MAX - SCALE_MIN)) * 100).toFixed(2) + '%"></span>';
      }).join('') + '</div></div>' +
      '<input class="scale-range" id="ui-scale-range" type="range" min="' + SCALE_MIN + '" max="' + SCALE_MAX + '" step="' + SCALE_STEP + '" value="' + uiScale + '" aria-label="界面缩放" aria-valuetext="' + uiScale + '%" data-input="uiScale"></div>' +
      '<div class="scale-labels" aria-hidden="true"><span>' + SCALE_MIN + '%</span><span>' + SCALE_DEFAULT + '%</span><span>' + SCALE_MAX + '%</span></div></div>' +
      '<div class="scale-foot"><span>实时预览 · 自动保存' + (readonly ? ' · 只读' : '') + '</span>' +
      '<button type="button" class="scale-reset" id="scale-reset" data-action="resetScale"' + (uiScale === SCALE_DEFAULT ? ' disabled' : '') + '>恢复默认</button></div>' +
      '</section></div>';
  }
  function renderSettings() {
    var bootBusy = busy === 'autostart';
    var tetherBusy = busy === 'tether';
    var service = group([
      listRow({ action: 'toggleBoot', icon: 'power-fill', title: '开机自启', switch: st ? st.desired.autostart : false, loading: bootBusy, sub: bootBusy ? '正在切换…' : '', disabled: readonly || !!busy }),
      listRow({ action: 'scopeSheet', icon: 'sliders-horizontal-fill', title: '透明接管', value: scopeText(), sub: st && st.actual.core === 'running' ? '' : '启动服务后生效', disabled: readonly || !!busy }),
      listRow({ action: 'modeSheet', icon: 'shield-check-fill', title: '透明代理模式', value: modeText(), sub: serviceRunning() ? '服务运行中，停止后才能切换' : 'IPv4 TCP 用 REDIRECT 还是 TPROXY', disabled: readonly || !!busy }),
      listRow({ action: 'toggleTether', icon: 'wifi-high-fill', title: '热点 / USB 共享', switch: tetherOn(), loading: tetherBusy, sub: tetherBusy ? '正在切换热点共享…' : tetherSub(), disabled: readonly || !!busy }),
      listRow({ action: 'coreSheet', icon: 'hard-drive-fill', title: '核心管理', value: coreRowValue() }),
      listRow({ action: 'panelSheet', icon: 'app-window-fill', title: '外部面板', value: st ? (st.desired.panel ? '已开启' : '已关闭') : '未知', sub: panelMismatchText() })
    ]);
    var manage = group([
      listRow({ action: 'diagSheet', icon: 'pulse-fill', title: '运行诊断', sub: '检查核心、配置与网络状态' })
    ]);
    var other = group([
      listRow({ action: 'aboutSheet', icon: 'info-fill', title: '关于 NakedSB', value: APP_VERSION })
    ]);
    return viewOpen() + renderAppearance() +
      '<div class="section-label">服务</div>' + service +
      '<div class="section-label">管理</div>' + manage +
      '<div class="section-label">其他</div>' + other +
      '<div class="group group-danger">' + listRow({ action: 'recover', icon: 'arrow-counter-clockwise-fill', title: '恢复系统网络', sub: '停止服务并撤销透明接管', danger: true, disabled: readonly || !!busy }) + '</div>' +
      '<p class="footnote">NakedSB · 基于 sing-box 的透明代理管理模块</p></div>';
  }

  // ── 底部 Sheet ──────────────────────────────
  /* choiceRow：pending = true 表示这一项正在提交（右侧勾选区变旋转图标，其余选项由调用方置 disabled）。 */
  function choiceRow(action, title, sub, selected, disabled, pending) {
    var off = !!disabled || !!pending;
    var check = pending ? spinnerRing('sm') : (selected ? icon('check-fat-fill') : '');
    return '<button type="button" class="choice-row' + (pending ? ' is-loading' : '') + '" data-action="' + action + '" role="radio" aria-checked="' + selected + '"' +
      (pending ? ' aria-busy="true"' : '') + (off ? ' disabled' : '') + '>' +
      '<span class="choice-copy"><span class="choice-title">' + esc(title) + '</span><span class="choice-sub">' + esc(sub) + '</span></span>' +
      '<span class="radio-check' + (pending ? ' loading' : '') + (selected ? ' selected' : '') + '" aria-hidden="true">' + check + '</span></button>';
  }
  function checkList(report) {
    if (!report || !report.checks || !report.checks.length) return '<p class="sheet-note">没有诊断结果</p>';
    return '<div class="check-list">' + report.checks.map(function (c) {
      return '<div class="check-row ' + (c.ok ? 'ok' : 'fail') + '">' + icon(c.ok ? 'check-fat-fill' : 'x-fill') +
        '<div class="check-copy"><div class="check-name">' + esc(c.name) + (c.ok ? '' : ' <span class="badge-warn">失败</span>') + '</div>' +
        (c.detail ? '<div class="check-detail">' + esc(c.detail) + '</div>' : '') +
        (c.hint ? '<div class="check-hint">' + esc(c.hint) + '</div>' : '') + '</div></div>';
    }).join('') + '</div>';
  }
  /* probeBlock：连通测试结果（本地入口 / DNS / 直连 / 代理）。
   * 只在用户点击“开始连通测试”后由 `sb probe --json` 得到，不自动轮询。 */
  function probeRow(label, item) {
    var it = item || { ok: false, ms: 0, detail: '' };
    return '<div class="check-row ' + (it.ok ? 'ok' : 'fail') + '">' + icon(it.ok ? 'check-fat-fill' : 'x-fill') +
      '<div class="check-copy"><div class="check-name">' + esc(label) + (it.ok ? '' : ' <span class="badge-warn">失败</span>') +
      (it.ms ? ' · ' + esc(String(it.ms)) + ' ms' : '') + '</div>' +
      (it.detail ? '<div class="check-detail">' + esc(it.detail) + '</div>' : '') + '</div></div>';
  }
  function probeBlock() {
    if (probe.loading) {
      return '<div class="state-box"><strong>正在测试连通性…</strong><ul><li>依次检查本地入口、DNS、直连与代理，通常需要数秒。</li></ul></div>';
    }
    if (probe.error) return '<div class="inline-note">' + icon('warning-circle-fill') + '<div>' + esc(probe.error) + '</div></div>';
    var d = probe.data;
    if (!d) return '<div class="state-box">点击“开始连通测试”，检查本地入口、DNS、直连与代理。</div>';
    return '<div class="check-list">' +
      probeRow('本地入口', d.ingress) + probeRow('DNS 解析', d.dns) + probeRow('直连', d.direct) + probeRow('代理转发', d.proxy) +
      '</div><p class="sheet-note">' + (d.ok ? '四项全部通过' : '存在未通过项') + (d.testedAt ? ' · ' + esc(fmtTime(d.testedAt)) : '') + '</p>';
  }
  /* fmtSize：本地核心候选的文件体积（十进制友好显示）。 */
  function fmtSize(n) {
    var v = Number(n) || 0;
    if (v <= 0) return '0 B';
    if (v < 1024) return v + ' B';
    if (v < 1024 * 1024) return (v / 1024).toFixed(1) + ' KB';
    return (v / (1024 * 1024)).toFixed(1) + ' MB';
  }
  /* coreArgOf：把候选条目换成交给管理器的 <目录序号>/<文件名>（未知目录时只用文件名）。 */
  function coreArgOf(it) {
    if (!it) return '';
    var idx = corePick.dirs.indexOf(it.dir);
    return idx >= 0 && idx <= 99 ? idx + '/' + it.name : it.name;
  }
  function corePickBlock() {
    var out = '';
    if (corePick.loading) {
      out = '<div class="state-box"><strong>正在扫描本地核心…</strong><ul><li>只扫描下载目录与临时目录的顶层文件。</li></ul></div>';
    } else if (corePick.error) {
      out = '<div class="inline-note">' + icon('warning-circle-fill') + '<div>' + esc(corePick.error) + '</div></div>';
    } else if (!corePick.loaded) {
      out = '<div class="state-box">' + (readonly
        ? '只读模式下不读取本地文件。'
        : '点击“扫描本地核心”，列出下载目录与临时目录里的核心文件。') + '</div>';
    } else if (!corePick.items.length) {
      out = '<div class="state-box">没有找到可安装的 sing-box 核心：请把官方压缩包（如 sing-box-*-android-arm64.tar.gz）或解压后的 sing-box 二进制放到下载目录或 /data/local/tmp 顶层。</div>';
    } else {
      out = '<div class="core-pick-list">' + corePick.items.map(function (it, i) {
        var sub = (it.dir || '未知目录') + ' · ' + fmtSize(it.size) + ' · ' + (B.CORE_KINDS[it.kind] || '其它') +
          (it.mtime ? ' · ' + fmtTime(it.mtime) : '');
        return choiceRow('corePick:' + i, it.name, sub, corePick.index === i);
      }).join('') + '</div>';
    }
    if (corePick.loaded && !corePick.loading && !corePick.error && corePick.skipped.length) {
      // 相关但不可安装的 sing-box 文件：只提示文件名与原因，不进可选列表。
      var shown = corePick.skipped.slice(0, 3).map(function (sk) { return sk.name + '（' + sk.reason + '）'; }).join('；');
      var more = corePick.skipped.length > 3 ? ' 等共 ' + corePick.skipped.length + ' 个' : '';
      out += '<div class="inline-note" data-role="core-skipped">' + icon('warning-circle-fill') + '<div>已跳过不兼容的 sing-box 文件：' + esc(shown + more) + '</div></div>';
    }
    var sha = '<label class="text-field" for="core-sha-input">' + icon('shield-check-fill') +
      '<input id="core-sha-input" type="text" autocomplete="off" autocapitalize="none" spellcheck="false" maxlength="64" placeholder="可选：粘贴 SHA-256 校验值" data-input="coreSha" value="' + esc(corePick.sha) + '"' + (busy ? ' disabled' : '') + '></label>' +
      '<p class="field-hint">留空则不校验摘要；填写后必须与所选文件字节完全一致。</p>';
    return out + sha +
      '<div class="actions-row">' +
      pendingButton('scanCoreList', corePick.loading ? '正在扫描…' : '扫描本地核心', 'folder-fill', 'secondary', readonly || corePick.loading || !!busy) +
      pendingButton('installCore', '安装所选核心', 'hard-drive-fill', 'primary', readonly || !!busy || corePick.index < 0) +
      '</div>' +
      '<p class="sheet-note">安装会重启核心并中断当前连接；管理器会先备份当前核心，失败自动恢复。</p>';
  }
  function secretBlock() {
    if (secret.visible && secret.value) {
      return '<div class="secret-box" id="secret-box">' + esc(secret.value) + '</div>' +
        '<p class="sheet-note">仅在本机临时显示，15 秒后自动隐藏；不写入日志或本地缓存。</p>';
    }
    return '<div class="secret-box hidden-value" id="secret-box">••••••••••••</div>' +
      '<p class="sheet-note">密钥不落日志、不写本地缓存；可直接“复制密钥”，无需先显示。</p>';
  }
  function appRow(app, i) {
    var sel = apps.selected.some(function (a) { return a.package === app.package && a.uid === app.uid; });
    var tone = toneOf(app.package);
    var letter = '<span class="letter">' + esc((app.label || app.package || '?').trim().charAt(0).toUpperCase() || '?') + '</span>';
    var art = app.icon ? letter + '<img src="' + esc(app.icon) + '" alt="" data-app-icon>' : letter;
    return '<button type="button" class="app-row" data-action="appToggle:' + i + '" aria-pressed="' + sel + '">' +
      '<span class="app-icon ' + (app.icon ? '' : tone) + '">' + art + '</span>' +
      '<span class="row-copy"><span class="row-title">' + esc(app.label || app.package) + '</span>' +
      '<span class="row-sub">' + esc(app.package) + ' · UID ' + esc(app.uid) + (app.user ? ' · 用户 ' + esc(app.user) : '') + '</span></span>' +
      '<span class="app-check" aria-hidden="true">' + (sel ? icon('check-fat-fill') : '') + '</span></button>';
  }
  function drawApps() {
    var box = $('app-list');
    if (!box) return;
    if (apps.mode === 'manual') {
      var applyBtn = $('app-apply');
      box.innerHTML = '<div class="state-box"><strong>' + esc(apps.reason || '无法读取应用列表') + '</strong>' +
        '<ul><li>可在下方粘贴每行 <code>包名 UID</code>（可选第三列用户 ID）。</li><li>无效行会被丢弃，不会执行任何输入。</li></ul></div>' +
        '<textarea class="txt-area" id="app-manual" spellcheck="false" autocomplete="off" placeholder="org.example.browser 10121"' + (busy ? ' disabled' : '') + '>' + esc(apps.manual) + '</textarea>' +
        (apps.dropped ? '<p class="field-error">已忽略 ' + apps.dropped + ' 行无效内容</p>' : '') +
        '<p class="sheet-note">例如：<code>org.example.browser 10121</code></p>';
      var ta = $('app-manual');
      if (ta) ta.addEventListener('input', function () { apps.manual = ta.value; });
      if (applyBtn) {
        applyBtn.disabled = false;
        applyBtn.textContent = '解析并应用';
        applyBtn.dataset.action = 'applyManualApps';
      }
      return;
    }
    var q = (apps.query || '').trim().toLowerCase();
    var rows = apps.list.map(function (a, i) { return { a: a, i: i }; }).filter(function (x) {
      if (!q) return true;
      return (x.a.label || '').toLowerCase().indexOf(q) >= 0 || x.a.package.toLowerCase().indexOf(q) >= 0 || String(x.a.uid).indexOf(q) >= 0;
    });
    box.innerHTML = rows.length ? rows.map(function (x) { return appRow(x.a, x.i); }).join('') : '<div class="app-empty">未找到匹配的应用</div>';
    Array.prototype.forEach.call(box.querySelectorAll('img[data-app-icon]'), function (img) {
      img.addEventListener('error', function () { img.remove(); });
    });
    var apply = $('app-apply');
    if (apply) {
      var n = apps.selected.length;
      apply.disabled = n === 0;
      apply.textContent = (apps.pick === 'exclude' ? '应用排除列表 · 已排除 ' : '应用所选应用 · 已选 ') + n + ' 个';
      apply.dataset.action = 'applyApps';
    }
  }
  function buildSheet(kind) {
    switch (kind) {
      case 'core': {
        var info = core.info || {};
        var okCore = core.ok;
        var ce = core.error || null;
        return {
          title: '核心管理',
          body: group([
            listRow({ icon: 'hard-drive-fill', title: '核心状态', value: core.loaded ? (okCore ? core.label : (core.label || '不可用')) : '—', arrow: false }),
            listRow({ icon: 'file-code-fill', title: '核心版本', value: info.version || (okCore && core.pending ? '待检测' : '—'), arrow: false }),
            listRow({ icon: 'pulse-fill', title: '运行版本', value: (st && st.core.version) || info.runningVersion || '—', arrow: false }),
            listRow({ icon: 'list-checks-fill', title: 'ELF', value: info.elf || '—', arrow: false })
          ]) +
            (ce ? '<div class="inline-note">' + icon('warning-circle-fill') + '<div>' + esc(errText(ce)) + '</div></div>' : '') +
            (okCore && core.pending ? '<p class="sheet-note">已检测到核心文件，点击“重新检测”读取版本。</p>' : '') +
            (core.checkNote ? '<p class="sheet-note">上次检测：' + esc(core.checkNote) + '</p>' : '') +
            '<p class="sheet-intro sheet-block">将官方 Android ARM64 核心解压至以下位置，文件名为 <span class="nowrap">sing-box</span>。放置后点“重新检测”，无需重启手机。</p>' +
            pathBox(info.path || B.CORE_PATH, 'core', '核心路径') +
            (info.sha256 ? '<p class="sheet-note">SHA-256 · <code>' + esc(info.sha256) + '</code></p>' : '') +
            '<p class="sheet-note">回滚会把备份核心放回原位，运行中的连接会中断。</p>' +
            '<div class="section-label">本地核心安装</div>' + corePickBlock(),
          footer: pendingButton('recheckCore', '重新检测', 'arrow-clockwise-fill', 'primary', readonly || !!busy) +
            pendingButton('rollbackCore', '核心回滚', 'arrow-counter-clockwise-fill', 'secondary', readonly || !!busy)
        };
      }
      case 'panel': {
        var on = !!(st && st.desired.panel);
        var running = !!(st && st.actual.core === 'running');
        var actualPanel = panelActual();
        var panelBusy = busy === 'panel';
        return {
          title: '外部面板',
          body: group([
            listRow({ action: 'togglePanel', icon: 'app-window-fill', title: '外部面板', sub: panelBusy ? '正在切换…' : '允许本机浏览器连接外部面板', switch: on, loading: panelBusy, disabled: readonly || !!busy }),
            listRow({ icon: 'wifi-high-fill', title: '控制接口', value: panelActualText(), arrow: false }),
            listRow({ icon: 'link-fill', title: '面板地址', value: '仅本机 127.0.0.1:9090', arrow: false })
          ]) +
            (panelMismatchText() ? '<div class="inline-note">' + icon('warning-circle-fill') + '<div>' + esc(panelMismatchText()) + '</div></div>' : '') +
            '<div class="section-label">面板密钥</div>' +
            secretBlock() +
            '<div class="actions-row">' + pendingButton('revealSecret', secret.visible ? '隐藏密钥' : '临时显示密钥', secret.visible ? 'eye-slash-fill' : 'eye-fill', 'secondary', readonly || !!busy) +
              button('copySecret', '复制密钥', 'copy-fill', 'secondary', readonly || !!busy) + '</div>' +
            '<p class="sheet-intro sheet-block">面板静态文件为可选组件，解压到以下目录（入口 index.html）。面板入口在系统浏览器中打开，不在本页内导航。</p>' +
            pathBox(B.UI_PATH, 'ui', '面板目录') +
            '<p class="sheet-note">' + (on ? (running ? '服务运行中，可在外部浏览器打开面板。' : '启动服务后可打开面板。') : '面板控制接口已关闭。') + '</p>',
          footer: button('openPanel', '在浏览器中打开', 'arrow-square-out-fill', 'primary', !on || !running || actualPanel === false)
        };
      }
      case 'external':
        return {
          title: '外部面板',
          body: '<p class="sheet-intro">面板仅在本机可用，需要在外部浏览器中打开，并输入本机控制接口密钥。</p>' +
            '<div class="path-box"><code>' + esc(B.PANEL_URL) + '</code><button type="button" class="copy-pill" data-action="copy:panel" aria-label="复制面板地址">' + icon('copy-fill') + '复制</button></div>' +
            '<p class="sheet-note">本页面不会在 Root 桥内导航到该地址。</p>',
          footer: button('closeSheet', '完成', '', 'primary')
        };
      case 'source':
        return {
          title: '配置链接',
          autofocus: '#source-input',
          body: '<p class="sheet-intro">填写 Sub-Store 生成的完整 JSON 配置链接，仅支持 HTTPS，不含账号、密码或片段。</p>' +
            '<label class="text-field" for="source-input">' + icon('link-fill') +
            '<input id="source-input" type="password" inputmode="url" autocomplete="off" autocapitalize="none" spellcheck="false" maxlength="6144" placeholder="https://…" data-input="source" aria-describedby="source-hint source-error"' + (busy ? ' disabled' : '') + '>' +
            '<button type="button" class="field-eye" data-action="toggleSourceVis" aria-label="显示链接"' + (busy ? ' disabled' : '') + '>' + icon('eye-fill') + '</button></label>' +
            '<p class="field-hint" id="source-hint">仅保存链接，不会立即下载。</p>' +
            '<p class="field-error" id="source-error" role="alert"></p>' +
            '<p class="sheet-note">链接不会写入页面缓存或日志区。</p>',
          footer: pendingButton('saveSource', '保存链接', '', 'primary', readonly || !!busy)
        };
      case 'scope': {
        var sc = st ? st.desired.scope : 'off';
        var scopeLock = !!busy;
        return {
          title: '透明接管',
          body: '<p class="scope-desc">指定应用只接管应用自身的流量。系统代查的 DNS 可能直连；依赖 FakeIP 请选全部应用。</p>' + group([
            choiceRow('scope:off', '仅核心运行', '透明接管关闭，应用流量不经过核心', sc === 'off', scopeLock, busyTarget === 'scope:off'),
            choiceRow('scope:some', '指定应用', sc === 'uid' ? scopeText() : '选择需要接管的应用', sc === 'uid', scopeLock, busyTarget === 'scope:some'),
            choiceRow('scope:exclude', '排除指定应用', sc === 'exclude' ? scopeText() : '选择不经过代理的应用，其余全部接管', sc === 'exclude', scopeLock, busyTarget === 'scope:exclude'),
            choiceRow('scope:all', '全部应用', '接管应用的 TCP、UDP 和系统普通 DNS，保留必要例外', sc === 'all', scopeLock, busyTarget === 'scope:all')
          ]) + '<p class="sheet-note">开启或扩大范围前会再次确认，切换时已有连接可能中断。</p>'
        };
      }
      case 'mode': {
        var curMode = modeOf();
        var modeRunning = serviceRunning();
        var modeLock = modeRunning || !!busy;
        return {
          title: '透明代理模式',
          body: '<p class="sheet-intro">选择透明接管方式。</p>' + group([
            choiceRow('mode:hybrid', '混合模式（hybrid）', 'IPv4 TCP 走 REDIRECT，UDP 走 TPROXY；IPv6 保持不变', curMode === 'hybrid', modeLock, busyTarget === 'mode:hybrid'),
            choiceRow('mode:tproxy', 'TPROXY 模式（tproxy）', 'IPv4 与 IPv6 的 TCP、UDP 全部走 TPROXY', curMode === 'tproxy', modeLock, busyTarget === 'mode:tproxy')
          ]) +
            (modeRunning ? '<div class="inline-note">' + icon('warning-circle-fill') + '<div><strong>服务运行中</strong>：请先停止服务（停止服务或恢复系统网络），再回来切换模式。</div></div>' : '') +
            '<p class="sheet-note">切换模式需先停止服务；新安装默认混合模式，旧版升级沿用 TPROXY。</p>',
          footer: button('closeSheet', '关闭', '', 'secondary')
        };
      }
      case 'apps': {
        var excludeMode = apps.pick === 'exclude';
        return {
          title: excludeMode ? '排除指定应用' : '选择应用', tall: true,
          top: '<div class="app-search-wrap"><label class="search-field">' + icon('magnifying-glass-fill') +
            '<input id="app-search" type="search" placeholder="搜索应用或包名" autocomplete="off" spellcheck="false" data-input="appSearch" aria-label="搜索应用或包名"></label></div>',
          body: '<p class="sheet-note app-note">' + (excludeMode
            ? '所选应用不经过代理，其余应用全部接管。只保存包名与 Android 用户；应用前会重新核对 UID。'
            : '只保存包名与 Android 用户；应用前会重新核对 UID。') + '</p><div class="app-list" id="app-list"></div>',
          footer: '<button type="button" class="btn primary" id="app-apply" data-action="applyApps" disabled>' + (excludeMode ? '应用排除列表' : '应用') + '</button>'
        };
      }
      case 'diag':
        return {
          title: '运行诊断',
          body: '<div class="diag-head">' + icon('flask-fill') + '实时检测核心、配置与网络状态</div>' +
            (doctor ? checkList(doctor) : '<div class="state-box">尚未读取诊断结果</div>') +
            (doctor ? '<p class="sheet-note">' + (doctor.ready ? '全部检查通过' : '存在未通过项') + ' · daemon ' + (doctor.daemon ? '运行中' : '未运行') +
              ' · ' + esc(fmtTime(doctor.generatedAt)) + '</p>' : '') +
            (st ? '<p class="sheet-note">当前状态：' + esc(healthLabel(st)) + ' · 接管：' + esc(netText()) + '</p>' : '') +
            '<div class="section-label">连通测试</div>' + probeBlock() +
            '<div class="actions-row">' + pendingButton('runProbe', probe.loading ? '正在测试…' : '开始连通测试', 'pulse-fill', 'secondary', probe.loading || !!busy) + '</div>' +
            '<p class="sheet-note">连通测试只在你点击时运行，不修改任何设置，也不会自动轮询。</p>',
          footer: pendingButton('runDoctor', '重新诊断', 'arrow-clockwise-fill', 'primary', !!busy) + button('diagLogs', '查看网络日志', 'scroll-fill', 'secondary')
        };
      case 'about':
        return {
          title: '关于',
          /* 字标：内联 SVG，宽度 100% 跟随内容列；textLength 钉住总宽，换字体/缩放都不换行不溢出 */
          body: '<div class="about-brand">' +
            '<svg class="about-wordmark" viewBox="0 0 320 68" role="img" aria-label="NakedSB" focusable="false" xmlns="http://www.w3.org/2000/svg">' +
            '<text x="160" y="54" text-anchor="middle" textLength="316" lengthAdjust="spacingAndGlyphs">NakedSB</text>' +
            '</svg>' +
            '<p>基于 sing-box 的 Android 透明代理管理模块。</p></div>' +
            group([
              listRow({ title: '版本', value: APP_VERSION, arrow: false }),
              listRow({ title: '模块 ID', value: 'NakedSB', arrow: false }),
              listRow({ title: '桥接', value: readonly ? '只读（无 WebUI 桥接）' : 'Root WebUI', arrow: false })
            ]) +
            '<p class="sheet-note">界面离线自包含，不加载任何外部资源。</p>'
        };
      case 'copy':
        return {
          title: '复制内容',
          body: '<p class="sheet-intro">当前环境无法自动写入剪贴板，请长按文本手动复制。</p>' +
            '<textarea class="copy-area" id="copy-area" readonly></textarea>',
          footer: button('selectCopy', '全选', 'check-fill', 'secondary')
        };
      default:
        return { title: '', body: '' };
    }
  }
  /* sheetFields：记录弹层内输入控件的当前值，重建 DOM 后按 id 恢复。
   * 只在本页内存中短暂保存，不写 localStorage、不写日志。 */
  function sheetFields(panel) {
    var out = {};
    if (!panel || !panel.querySelectorAll) return out;
    var nodes = panel.querySelectorAll('input[id], textarea[id], select[id]');
    Array.prototype.forEach.call(nodes, function (n) {
      if (n.id) out[n.id] = n.value;
    });
    return out;
  }
  function renderSheet() {
    if (!overlay || overlay.type !== 'sheet') return;
    var c = buildSheet(overlay.kind);
    var panel = $('sheet-panel');
    var cls = 'sheet-panel' + (c.tall ? ' tall' : '');
    // 弹层里正在执行写操作（含回读对账）时，关闭按钮半透明禁用：不丢输入、不误关。
    var locked = sheetWriteBusy();
    // 抓手条与标题栏包在 .sheet-top 里：整块顶部区域（全宽、无 gesture 冲突）都可下拉关闭。
    var html = '<div class="sheet-top"><div class="sheet-grip"></div>' +
      '<div class="sheet-head"><h2 id="sheet-title">' + esc(c.title) + '</h2><button type="button" class="sheet-close' + (locked ? ' locked' : '') + '" data-action="closeSheet" aria-label="关闭"' + (locked ? ' disabled' : '') + '>' + icon('x-fill') + '</button></div></div>' +
      (c.top || '') +
      '<div class="sheet-body">' + c.body + '</div>' +
      (c.footer ? '<div class="sheet-foot">' + c.footer + '</div>' : '');
    // 内容完全一致时不重建 DOM：滚动位置、输入焦点与已输入内容都原样保留。
    // 重建只替换 #sheet-panel 的 innerHTML（外壳元素本身不换），所以下拉跟手写在面板上的
    // 内联 transform / transition 不会因重绘丢失，拖拽中被重绘也不断手势。
    if (html !== sheetHtml) {
      var prevBody = panel.querySelector ? panel.querySelector('.sheet-body') : null;
      var keepScroll = prevBody ? prevBody.scrollTop : 0;
      var fields = sheetFields(panel);
      panel.className = cls;
      panel.innerHTML = html;
      sheetHtml = html;
      var body = panel.querySelector ? panel.querySelector('.sheet-body') : null;
      if (body && keepScroll) body.scrollTop = keepScroll;
      if (panel.querySelectorAll) {
        Array.prototype.forEach.call(panel.querySelectorAll('input[id], textarea[id], select[id]'), function (n) {
          if (n.id && Object.prototype.hasOwnProperty.call(fields, n.id)) n.value = fields[n.id];
        });
      }
    } else if (panel.className !== cls) {
      panel.className = cls;
    }
    if (overlay.kind === 'apps') {
      if (apps.mode === 'idle') probeApps();
      drawApps();
    }
    if (overlay.kind === 'copy') {
      var ta = $('copy-area');
      if (ta) ta.value = overlay.text || '';
    }
    if (c.autofocus) {
      var target = panel.querySelector ? panel.querySelector(c.autofocus) : null;
      if (target) target.focus({ preventScroll: true });
    }
  }

  /* ── Sheet 下拉关闭（抓手条 / 标题栏跟手，内容区到顶后才接管） ───────────────
   * 触发区：.sheet-grip 与 .sheet-head 始终可向下拖；.sheet-body 只在 scrollTop<=0 且向下滑时接管，
   * 其余情况放行给内容自己滚动（绝不干扰内部滚动）。
   * 跟手：清 transition，实时改 #sheet-panel 的 transform（保留 -50% 水平居中），#scrim 透明度随位移衰减。
   * 松手：位移 > min(110px, 面板高 28%) 或下滑速度 > 0.5px/ms → 用 transform 过渡滑出底部后关闭；
   * 否则以 iOS 曲线 cubic-bezier(.32,.72,0,1)（EASE_IOS）回弹原位。轻点抓手/标题不产生位移，不进入拖拽态，点击不受影响。
   * sheetWriteBusy() 为真（弹层内写操作提交中）时不跟手、不关闭，与关闭按钮/遮罩锁定一致。
   * #confirm-panel 不在本范围（它没有抓手，也不走 sheet 的手势通道）。 */
  function sheetPanel() { return $('sheet-panel'); }
  function sheetThreshold(h) { return Math.min(SHEET_DIS_DIST, h * SHEET_DIS_RATIO); }
  function eventMs(e) {
    var ts = e && e.timeStamp;
    return (typeof ts === 'number' && ts > 0) ? ts : Date.now();
  }
  /* resetSheetStyle：清掉面板与遮罩的内联 transform/transition/opacity，避免残留。
   * 关闭、重开、切换弹层内容（setSheet）时调用；拖拽中不动，否则跟手会断。 */
  function resetSheetStyle() {
    sheetToken++;
    var panel = sheetPanel(), scrim = $('scrim');
    if (panel && panel.style) { panel.style.transition = ''; panel.style.transform = ''; panel.style.opacity = ''; }
    if (scrim && scrim.style) { scrim.style.transition = ''; scrim.style.opacity = ''; }
    sheetDrag = null;
  }
  function startSheetTouch(e, t) {
    if (sheetDrag) return;
    var panel = sheetPanel();
    if (!panel || panel.hidden) return;
    var target = e.target;
    if (!target || typeof target.closest !== 'function') return;
    var zone = '', body = null;
    if (target.closest('.sheet-close')) {
      return;                                // 关闭按钮：放行给点击
    } else if (target.closest('.sheet-top') || target.closest('.sheet-grip') || target.closest('.sheet-head')) {
      zone = 'head';                         // 整个顶部区域（抓手条 + 标题栏及其留白）都可下拉
    } else {
      body = target.closest('.sheet-body');
      if (body) zone = 'body';
    }
    if (!zone) return;                       // 底部按钮区等：不接管，避免误拖
    var h = 0;
    var rect = typeof panel.getBoundingClientRect === 'function' ? panel.getBoundingClientRect() : null;
    if (rect && rect.height) h = rect.height;
    var y = t.clientY || 0;
    var ts = eventMs(e);
    sheetDrag = {
      zone: zone, body: body,
      y: y, ly: y, lt: ts, dy: 0, vy: 0, h: h || 1,
      locked: sheetWriteBusy(), dragging: false, cancel: false
    };
  }
  function moveSheetTouch(e, t) {
    var d = sheetDrag;
    if (!d) return;
    var y = t.clientY || 0;
    var dy = y - d.y;
    d.dy = dy;
    if (d.locked) return;                    // 写操作提交中：不跟手，松手时统一提示
    if (d.cancel) return;
    if (!d.dragging) {
      if (d.zone === 'body') {
        // 内容区：只有在顶部且向下滑时才接管，否则让内容自己滚
        if (dy <= 0 || (d.body && d.body.scrollTop > 0)) { d.cancel = true; return; }
        if (dy < SHEET_START_PX) return;
      } else {
        if (dy < 0) { d.dy = 0; return; }    // 向上拖不允许
        if (dy < SHEET_START_PX) return;
      }
      d.dragging = true;
    }
    var dist = dy > 0 ? dy : 0;
    d.dy = dist;
    var ts = eventMs(e);
    if (ts > d.lt) { d.vy = (y - d.ly) / (ts - d.lt); d.lt = ts; d.ly = y; }
    var panel = sheetPanel();
    if (panel && panel.style) {
      panel.style.transition = 'none';
      panel.style.transform = 'translate(-50%, ' + (dist / uiZoom()).toFixed(1) + 'px)';
    }
    var scrim = $('scrim');
    if (scrim && scrim.style) {
      var op = 1 - dist / d.h;
      scrim.style.opacity = String(op > 0 ? op : 0);
    }
    if (e.cancelable && typeof e.preventDefault === 'function') e.preventDefault();
  }
  function endSheetTouch(e, cancelled) {
    var d = sheetDrag;
    if (!d) return;
    sheetDrag = null;
    if (d.locked) {
      // 与关闭按钮/遮罩锁定一致：不跟手、不关闭；有明确下拉意图时给出与写操作一致的提示
      if (!cancelled && d.dy > SHEET_START_PX * 6) showToast('操作进行中，请等待完成');
      resetSheetStyle();
      return;
    }
    if (!d.dragging) { resetSheetStyle(); return; }   // 轻点抓手/标题：不关闭，交给 click
    var panel = sheetPanel(), scrim = $('scrim');
    if (!cancelled && e && eventMs(e) - d.lt > 100) d.vy = 0;   // 松手前已停住：不算甩动
    var dismiss = !cancelled && (d.dy > sheetThreshold(d.h) || d.vy > SHEET_DIS_VEL);
    var token = ++sheetToken;
    if (dismiss) {
      // 用 transform 过渡滑出底部，动画结束后再真正关闭
      if (panel && panel.style) {
        panel.style.transition = 'transform ' + SHEET_OUT_MS + 'ms ease-out';
        panel.style.transform = 'translate(-50%, ' + ((d.h + 20) / uiZoom()).toFixed(1) + 'px)';
      }
      if (scrim && scrim.style) {
        scrim.style.transition = 'opacity ' + SHEET_OUT_MS + 'ms ease-out';
        scrim.style.opacity = '0';
      }
      setTimeout(function () {
        if (token !== sheetToken) return;
        if (overlay && overlay.type === 'sheet') closeOverlay(false);
        resetSheetStyle();
      }, SHEET_OUT_MS);
    } else {
      // 未达阈值 / 取消：回弹原位
      if (panel && panel.style) {
        panel.style.transition = 'transform ' + SHEET_BACK_MS + 'ms ' + EASE_IOS;
        panel.style.transform = 'translate(-50%, 0px)';
      }
      if (scrim && scrim.style) {
        scrim.style.transition = 'opacity ' + SHEET_BACK_MS + 'ms ' + EASE_IOS;
        scrim.style.opacity = '';
      }
      setTimeout(function () {
        if (token !== sheetToken) return;
        resetSheetStyle();
      }, SHEET_BACK_MS);
    }
  }
  function cancelSheetTouch() { endSheetTouch(null, true); }

  // ── 业务动作 ────────────────────────────────
  /* syncStatus：打开与状态直接相关的弹层前重新读一次 status，
   * 避免拿旧的 scope / panel 值做决定或展示。只读，不触发任何写命令。 */
  function syncStatus() {
    if (readonly) return Promise.resolve();
    return refreshStatus().then(function () {
      render();
      if (overlay && overlay.type === 'sheet') renderSheet();
    });
  }
  /* goTab：底栏点击。与横滑落定共用 settleTab() 的定位/同步逻辑；点当前 tab 回到顶部（沿用旧行为）。 */
  function goTab(n) {
    if (overlay) closeOverlay(false);
    if (n === tab) { var el = pageEl(n); if (el) el.scrollTop = 0; }
    // 仅相邻页播放滑动过渡；跨多页直接切换，避免滑过尚未渲染的空白页。
    settleTab(n, { anim: Math.abs(n - tab) === 1 });
  }
  function startService() {
    if (!coreAvailable()) { openSheet('core'); return; }
    if (!configAvailable()) { goTab(1); showToast('请先添加并下载配置'); return; }
    write('start', 'start', undefined, { toast: '服务已启动，正在核验接管' });
  }
  function stopService() {
    write('stop', 'stop', undefined, { toast: '服务已停止' });
  }
  function restartService() {
    write('restart', 'restart', undefined, { toast: '服务已重启' });
  }
  /* “恢复系统网络”：停止服务并撤销透明接管 → sb stop（二次确认）。 */
  function recoverService(source) {
    confirmDialog({
      title: '恢复系统网络？',
      message: '停止服务并撤销透明接管，系统网络恢复直连，应用流量不再经过核心。',
      confirmLabel: '恢复网络',
      danger: true,
      onConfirm: function () {
        tab = 0;
        write('stop', 'stop', undefined, { toast: '已停止服务并撤销接管，系统网络已恢复' });
      },
      onCancel: source === 'home' ? null : function () { openSheet(source === 'retry' ? 'diag' : 'panel'); }
    });
  }
  /* 接管异常时的“重试接管”：只重新应用接管规则 → sb recover（不改期望运行状态）。 */
  function retryTakeover() {
    confirmDialog({
      title: '重试接管？',
      message: '重新应用透明接管规则，不改变当前运行状态与接管范围。若仍失败，请查看运行诊断。',
      confirmLabel: '重试接管',
      onConfirm: function () { write('recover', 'recover', undefined, { toast: '接管已重试，正在核验' }); },
      onCancel: function () { openSheet('diag'); }
    });
  }
  function rollbackConfig() {
    confirmDialog({
      title: '恢复上次配置？',
      message: '当前配置将被上一份可用配置替换，配置链接保持不变。',
      confirmLabel: '恢复配置',
      danger: true,
      onConfirm: function () { write('rollback', 'rollback', 'config', { toast: '已恢复上次配置' }); }
    });
  }
  function rollbackCore() {
    confirmDialog({
      title: '核心回滚？',
      message: '把备份核心放回原位并重新加载，现有连接会中断。',
      confirmLabel: '核心回滚',
      danger: true,
      onCancel: function () { openSheet('core'); },
      onConfirm: function () { write('rollback', 'rollback', 'core', { toast: '已回滚核心' }); }
    });
  }
  function updateConfig() {
    if (!st || !st.config.sourceSaved) { openSheet('source'); return; }
    if (!coreAvailable()) { openSheet('core'); return; }
    // 拉取远程配置期间，步骤条直接显示「正在拉取…」（旋转）+ 一行轻提示，避免看着静态列表以为卡死。
    updateStage = [['保存链接', '已保存'], ['下载配置', '正在拉取…'], ['校验配置', '未执行'], ['应用配置', '未执行']];
    write('update', 'update', undefined, {
      after: function () { updateStage = null; },
      toast: function (res, verdict) {
        // 配置内容与上一份相同：管理器不会推进 generation，这是成功而不是失败。
        if (verdict && verdict.unchanged) return '配置内容无变化，已是最新';
        return st && st.actual.core === 'running' ? '配置已更新并应用' : '配置已下载校验，待启动后应用';
      }
    });
  }
  function configCheck() {
    write('config-check', 'config-check', undefined, { toast: '配置校验通过' }).then(function (r) {
      if (r && r.ok) refreshConfigInfo().then(function () { render(); });
    });
  }
  function toggle(kind, verb, current, labelOn, labelOff) {
    write(kind, verb, current ? 'off' : 'on', {
      toast: function (res, verdict) {
        if (verdict && verdict.note) return verdict.note;
        return current ? labelOff : labelOn;
      }
    });
  }
  // 自动更新间隔（分钟）：本地先校验 15..43200，再走统一写操作对账。
  function saveAutoInterval() {
    var inp = $('auto-interval-input');
    if (!inp) return;
    var raw = String(inp.value || '').trim();
    if (!/^\d{1,5}$/.test(raw)) { showToast('请输入 ' + UPDATE_MIN + ' 到 ' + UPDATE_MAX + ' 之间的整数（分钟）'); return; }
    var n = Number(raw);
    if (n < UPDATE_MIN || n > UPDATE_MAX) { showToast('自动更新间隔最低值为 ' + UPDATE_MIN + ' 分钟，最高 ' + UPDATE_MAX + ' 分钟'); return; }
    write('auto-update-interval', 'auto-update-interval', 'set:' + n, {
      toast: function () { return '已设为每 ' + fmtInterval(n) + ' 更新'; }
    }).then(function (r) {
      if (r && r.ok) { intervalDraft = null; render(); }
    });
  }
  function loadSavedApps() {
    try { return B.unpackApps(localStorage.getItem(APPS_KEY) || ''); } catch (e) { return []; }
  }
  function saveSelectedApps(list) {
    var packed = B.packApps(list);
    apps.persisted = packed;
    try { localStorage.setItem(APPS_KEY, JSON.stringify(packed)); } catch (e) { /* 仅本次会话 */ }
  }
  function probeApps() {
    var res = B.probeApps();
    apps.mode = res.canPick ? 'pm' : 'manual';
    apps.list = res.apps || [];
    apps.reason = res.reason || '';
    apps.query = '';
    // 预选：持久化的包名 + Android 用户优先，其次按 status.desired.uids 反查。
    var picked = [];
    if (res.apps && res.apps.length) {
      var wantUids = (st && st.desired.uids) || [];
      // 当前接管范围与本选择器用途一致（uid ↔ 指定应用，exclude ↔ 排除指定应用）时，
      // 以管理器记录的真实 UID 列表为准，避免把另一种用途的缓存当成当前选择。
      var sameScope = !!st && (apps.pick === 'exclude' ? st.desired.scope === 'exclude' : st.desired.scope === 'uid');
      if (sameScope && wantUids.length) {
        picked = res.apps.filter(function (a) { return wantUids.indexOf(a.uid) >= 0; });
      }
      if (!picked.length) {
        var stored = B.packApps(apps.persisted || []);
        stored.forEach(function (w) {
          res.apps.forEach(function (a) {
            if (a.package === w.package && Number(a.user || 0) === w.user) picked.push(a);
          });
        });
      }
      if (!picked.length && wantUids.length) {
        picked = res.apps.filter(function (a) { return wantUids.indexOf(a.uid) >= 0; });
      }
    }
    apps.selected = picked;
  }
  /* appRecheckText 把重新核对的结果写成给用户看的条目：UID 变化要展示并确认，
   * 找不到的应用与共享 UID 不擅自套用（保留选择，但不发送）。 */
  function appRecheckText(re) {
    var lines = [];
    var exclude = apps.pick === 'exclude';
    var tail = exclude ? '本次不会排除' : '本次不会接管';
    re.changed.forEach(function (c) {
      lines.push(c.package + '（用户 ' + c.user + '）UID 已变化：' + c.from + ' → ' + c.to);
    });
    re.blocked.forEach(function (b) {
      if (b.reason === 'missing') lines.push(b.package + '（用户 ' + b.user + '）在系统中已不存在，' + tail);
      else lines.push(b.package + '（用户 ' + b.user + '）使用共享 UID ' + b.uid + '，' + (exclude ? '无法单独排除该应用' : '无法只接管该应用') + '，' + tail);
    });
    return lines;
  }
  /* sendScopeApps：只发送已按当前系统核验过的条目，并按 status 复核实际接管状态。 */
  function sendScopeApps(re) {
    var exclude = apps.pick === 'exclude';
    if (!re.apps.length) { showToast(exclude ? '没有通过核验的应用，未修改排除列表' : '没有通过核验的应用，未执行接管'); return; }
    apps.selected = re.apps.slice();
    var encoded = B.encodeApps(re.apps);
    if (!encoded.count) { showToast('没有可用的应用条目'); return; }
    var notes = [];
    if (re.changed.length) notes.push('已更新 ' + re.changed.length + ' 个应用的 UID');
    if (re.blocked.length) notes.push('已跳过 ' + re.blocked.length + ' 个未通过核验的条目');
    // exclude 模式把用途作为第二个参数交给管理器；uid 模式保持旧行为（不带参数）。
    var arg = exclude ? encoded.arg + ' exclude' : encoded.arg;
    write('scope-apps', 'scope-apps', arg, {
      toast: function (res, verdict) {
        // 服务未运行时只保存了意图：不能报告“已应用”。
        var pending = !!(verdict && verdict.pending);
        var head;
        if (exclude) head = pending ? '已保存排除列表 ' + encoded.count + ' 个应用，启动服务后生效' : '已排除 ' + encoded.count + ' 个应用';
        else head = pending ? '已保存 ' + encoded.count + ' 个应用，启动服务后生效' : '已应用 ' + encoded.count + ' 个应用';
        return head + (notes.length ? ' · ' + notes.join(' · ') : '');
      }
    });
  }
  function applyApps() {
    if (!apps.selected.length) return;
    var exclude = apps.pick === 'exclude';
    confirmDialog({
      title: exclude ? '排除所选应用？' : '接管所选应用？',
      message: exclude
        ? '将排除 ' + apps.selected.length + ' 个应用（这些应用不经过代理），其余应用的流量仍会被接管。'
        : '将接管 ' + apps.selected.length + ' 个应用的流量。系统代查的 DNS 可能不在此范围内。',
      confirmLabel: exclude ? '确认排除' : '确认接管',
      onCancel: function () { openSheet('apps'); },
      onConfirm: function () {
        var chosen = B.packApps(apps.selected);
        saveSelectedApps(chosen);
        // 只有拿得到系统当前应用列表时才能核对；拿不到时不做任何猜测。
        var fresh = apps.mode === 'pm' && apps.list.length ? B.probeApps() : null;
        var re = B.recheckApps(chosen, fresh && fresh.apps && fresh.apps.length ? fresh.apps : null);
        if (!re.checked) { sendScopeApps(re); return; }
        // 保留用户的选择（含被拦下的条目），已核验的条目写回系统当前 UID。
        saveSelectedApps(re.apps.concat(re.blocked.map(function (b) {
          return { package: b.package, user: b.user, uid: b.uid };
        })));
        var lines = appRecheckText(re);
        if (!lines.length) { sendScopeApps(re); return; }
        confirmDialog({
          title: re.apps.length ? '核验结果有变化，请再次确认' : '没有可应用的应用',
          message: lines.join('；') + (re.apps.length
            ? '。将继续' + (exclude ? '排除 ' : '接管 ') + re.apps.length + ' 个已通过核验的应用。'
            : '。请返回列表重新选择。'),
          confirmLabel: re.apps.length ? '确认并应用' : '返回选择',
          onCancel: function () { openSheet('apps'); },
          onConfirm: function () {
            if (re.apps.length) sendScopeApps(re);
            else { showToast(exclude ? '没有通过核验的应用，未修改排除列表' : '没有通过核验的应用，未执行接管', 5000); openSheet('apps'); }
          }
        });
      }
    });
  }
  function applyManualApps() {
    var parsed = B.parseManualApps(apps.manual);
    apps.dropped = parsed.dropped;
    if (!parsed.apps.length) {
      if (overlay) renderSheet();
      showToast('没有可解析的条目，请检查格式');
      return;
    }
    apps.selected = parsed.apps;
    saveSelectedApps(parsed.apps);
    applyApps();
  }
  function saveSource() {
    var input = $('source-input');
    if (!input) return;
    var err = $('source-error');
    var value = input.value.trim();
    function fail(msg) {
      if (err) err.textContent = msg;
      input.setAttribute('aria-invalid', 'true');
      input.focus();
    }
    if (!value) { fail('请填写配置链接'); return; }
    if (value.length > 6144) { fail('链接过长，请检查是否完整'); return; }
    if (/[\s\u0000-\u001f\u007f]/.test(value)) { fail('链接不能包含空白或控制字符'); return; }
    try {
      var u = new URL(value);
      if (u.protocol !== 'https:' || !u.hostname || u.username || u.password || u.hash) throw new Error('invalid');
    } catch (e) {
      fail('仅支持不含账号、密码或片段的 HTTPS 链接');
      return;
    }
    var arg = B.b64urlEncode(value);
    if (!/^[A-Za-z0-9_-]+$/.test(arg)) { fail('链接编码失败'); return; }
    // 提交期间不清空输入框内容（只禁用）：失败时用户可直接修改重试；成功后弹层关闭。
    write('save-url', 'save-url', arg, {
      toast: '已保存，尚未下载',
      after: function () { if (err) err.textContent = ''; }
    }).then(function (r) {
      if (r && r.ok) {
        // 弹层在 busy 期间被重建过，变量 input 可能已是脱离 DOM 的旧节点；清空当前节点。
        var cur = $('source-input');
        if (cur) cur.value = '';
        closeOverlay(false);
      }
    });
  }
  /* 重新检测核心：sb core-check 校验可执行并读出真实版本，再用 sb core-info 刷新磁盘信息。 */
  function recheckCore() {
    core.checkVersion = '';
    write('core-check', 'core-check', undefined, {
      toast: '核心检查通过',
      // core-check 属于 CORE_WRITE_KINDS：write 内部已并发 refreshStatus + refreshCoreInfo。
      // 在这里（刷新之前）把 core-check 输出的版本交给 core，随后的 core-info 直接合并版本，不再多发一次命令。
      beforeRefresh: function (res) {
        var kv = B.parseKV(res.stdout || '');
        core.checkVersion = (kv.version || '').trim();
        core.checkNote = '';
      }
    }).then(function (r) {
      if (!r) return;
      if (!r.ok && (r.stage || r.cause)) {
        core.checkNote = errText({ stage: r.stage, cause: r.cause, hint: r.hint });
        render();
        if (overlay && overlay.type === 'sheet' && overlay.kind === 'core') renderSheet();
      }
    });
  }
  /* loadCoreList：只读扫描本地核心候选（core-list --json）。
   * 不自动定时、不在打开诊断时调用；只在核心管理弹层打开或用户点“扫描本地核心”时读取。 */
  function loadCoreList(force) {
    if (readonly) return Promise.resolve();
    if (corePick.loading) return Promise.resolve();
    if (corePick.loaded && !force) return Promise.resolve();
    corePick.loading = true;
    if (overlay && overlay.type === 'sheet' && overlay.kind === 'core') renderSheet();
    return afterPaint().then(function () {
      return B.invoke('core-list');
    }).then(function (res) {
      corePick.loading = false;
      corePick.loaded = true;
      if (res.timedOut) {
        corePick.error = '扫描本地核心超时，请稍后重试';
      } else if (!res.ok) {
        corePick.error = '扫描本地核心失败：' + (B.parseError(res.stderr, res.errno).cause || '无法读取目录');
      } else {
        var doc = B.parseCoreList(res.stdout);
        if (!doc) {
          corePick.error = '本地核心列表无法解析';
        } else {
          corePick.dirs = doc.dirs;
          corePick.items = doc.items;
          corePick.skipped = doc.skipped || [];
          corePick.index = -1;
          corePick.error = '';
        }
      }
      if (overlay && overlay.type === 'sheet' && overlay.kind === 'core') renderSheet();
    });
  }
  /* installCore：二次确认后用 core-install 安装本地核心。
   * 安装会重启核心（中断现有连接），因此必须二次确认；成功与否以真实回读状态为准。 */
  function installCore() {
    var it = corePick.items[corePick.index];
    if (!it) { showToast('请先选择要安装的核心文件'); return; }
    var arg = coreArgOf(it);
    var sha = String(corePick.sha || '').trim();
    if (sha && !/^[0-9a-fA-F]{64}$/.test(sha)) { showToast('SHA-256 必须是 64 位十六进制，留空则不校验'); return; }
    confirmDialog({
      title: '安装本地核心？',
      message: '将把 ' + it.name + ' 安装为核心并重新加载，现有连接会中断。' +
        (sha ? '安装前会校验 SHA-256。' : '未填写 SHA-256，不做摘要校验。'),
      confirmLabel: '安装核心',
      danger: true,
      onCancel: function () { openSheet('core'); },
      onConfirm: function () {
        write('core-install', 'core-install', sha ? arg + ' ' + sha.toLowerCase() : arg, { toast: '核心已安装并重新加载' })
          .then(function (r) {
            if (r && r.ok) {
              corePick.index = -1;
              corePick.sha = '';
              corePick.skipped = [];
              corePick.loaded = false;
              return refreshCoreInfo().then(function () {
                openSheet('core');
                loadCoreList(true);
              });
            }
            openSheet('core');
          });
      }
    });
  }
  function runDoctor() {
    if (busy) { showToast('请等待当前操作完成'); return Promise.resolve(); }
    if (readonly) { showToast('只读模式：未检测到 Root WebUI 环境'); return Promise.resolve(); }
    busy = 'doctor';
    render();
    // 诊断弹层已打开时同步重绘，让「重新诊断」按钮立即进入旋转 + 进行中文案（顶部进度条之外的另一处即时反馈）。
    if (overlay && overlay.type === 'sheet' && overlay.kind === 'diag') renderSheet();
    return afterPaint().then(function () {
      return B.invoke('doctor');
    }).then(function (res) {
      busy = '';
      if (res.timedOut) { doctor = null; showToast('诊断超时'); }
      else {
        // doctor 未就绪时退出码为 1，但 stdout 仍是完整 JSON。
        var rep = B.parseDoctor(res.stdout);
        doctor = rep;
        if (!rep) showToast(B.parseError(res.stderr, res.errno).cause || '诊断失败');
      }
      render();
      if (overlay && overlay.type === 'sheet' && overlay.kind === 'diag') renderSheet();
    });
  }
  /* runProbe：按需连通测试（sb probe --json）。只读、不修改设置、不自动轮询。 */
  function runProbe() {
    if (busy) { showToast('请等待当前操作完成'); return Promise.resolve(); }
    if (readonly) { showToast('只读模式：未检测到 Root WebUI 环境'); return Promise.resolve(); }
    busy = 'probe';
    probe.loading = true;
    probe.error = '';
    if (overlay && overlay.type === 'sheet' && overlay.kind === 'diag') renderSheet();
    return afterPaint().then(function () {
      return B.invoke('probe');
    }).then(function (res) {
      busy = '';
      probe.loading = false;
      if (res.timedOut) {
        probe.data = null;
        probe.error = '连通测试超时，未取得结果';
        showToast('连通测试超时，未取得结果', 6000);
      } else if (!res.ok) {
        probe.data = null;
        probe.error = '连通测试失败：' + (B.parseError(res.stderr, res.errno).cause || '未能完成测试');
        showToast(probe.error, 6000);
      } else {
        var rep = B.parseProbe(res.stdout);
        if (!rep) {
          probe.data = null;
          probe.error = '连通测试结果无法解析';
          showToast('连通测试结果无法解析', 6000);
        } else {
          probe.data = rep;
          probe.error = '';
        }
      }
      render();
      if (overlay && overlay.type === 'sheet' && overlay.kind === 'diag') renderSheet();
    });
  }
  function stopSecretTimer() {
    if (secret.timer) { clearTimeout(secret.timer); secret.timer = 0; }
  }
  /* 隐藏态复制的短时内存预热：打开面板弹层时读一次密钥，不显示、不落盘、不写日志，
   * 最长保留 15 秒或在关闭弹层/隐藏/重新读取时立即清除。用户点击复制时可同步写入剪贴板，
   * 避免跨 WebUI 桥异步回调导致 WebView 用户手势过期。 */
  function clearPreloadSecret() {
    secret.preloadToken++;
    secret.preload = '';
    secret.preloadPromise = null;
    if (secret.preloadTimer) { clearTimeout(secret.preloadTimer); secret.preloadTimer = 0; }
  }
  function preloadSecret() {
    if (readonly || secret.visible || secret.preload || secret.preloadPromise) return;
    var token = ++secret.preloadToken;
    var p = B.invoke('panel-secret').then(function (res) {
      if (token !== secret.preloadToken || !overlay || overlay.type !== 'sheet' || overlay.kind !== 'panel') return '';
      if (res.timedOut || !res.ok) return '';
      var value = (B.parseKV(res.stdout) || {}).panel_secret || '';
      if (!value) return '';
      secret.preload = value;
      secret.preloadPromise = null;
      secret.preloadTimer = setTimeout(clearPreloadSecret, 15000);
      return value;
    }, function () { return ''; });
    secret.preloadPromise = p;
  }
  function hideSecret() {
    stopSecretTimer();
    secret.token++;              // 隐藏后到达的结果同样丢弃
    secret.value = '';
    secret.visible = false;
    clearPreloadSecret();
    if (overlay && overlay.type === 'sheet' && overlay.kind === 'panel') renderSheet();
  }
  function revealSecret() {
    if (secret.visible) { hideSecret(); return; }
    if (busy) { showToast('请等待当前操作完成'); return; }
    if (readonly) { showToast('只读模式：未检测到 Root WebUI 环境'); return; }
    clearPreloadSecret();
    busy = 'panel-secret';
    var token = ++secret.token;
    render();
    if (overlay && overlay.type === 'sheet' && overlay.kind === 'panel') renderSheet();
    return afterPaint().then(function () {
      return B.invoke('panel-secret');
    }).then(function (res) {
      busy = '';
      // 迟到或已失效的结果（弹层关闭、换了弹层、重新请求过）一律丢弃，密钥值不留存。
      if (token !== secret.token || !overlay || overlay.type !== 'sheet' || overlay.kind !== 'panel') {
        stopSecretTimer();
        secret.value = '';
        secret.visible = false;
        render();
        return;
      }
      if (res.timedOut) {
        secret.value = '';
        secret.visible = false;
        render();
        renderSheet();
        showToast('读取密钥超时，未显示密钥');
        return;
      }
      if (!res.ok) {
        secret.value = '';
        secret.visible = false;
        render();
        renderSheet();
        showToast(errText(B.parseError(res.stderr, res.errno), '读取密钥失败'));
        return;
      }
      var kv = B.parseKV(res.stdout);
      var value = kv.panel_secret || '';
      if (!value) { secret.value = ''; secret.visible = false; render(); renderSheet(); showToast('未返回密钥'); return; }
      secret.value = value;
      secret.visible = true;
      render();
      renderSheet();
      stopSecretTimer();
      secret.timer = setTimeout(hideSecret, 15000);
    });
  }
  /* deliverSecret：把密钥写进系统剪贴板。
   * 不允许回落到会把密钥留在屏幕上的“复制内容”弹层，也不写 URL、日志或本地缓存。 */
  function deliverSecret(value) {
    return writeClipboard(value).then(function (ok) {
      if (ok) { showToast('已复制密钥'); return true; }
      showToast('当前环境无法写入剪贴板，请用“临时显示密钥”后手动复制', 6000);
      return false;
    });
  }
  /* copySecret：一键复制面板密钥。
   * - 密钥处于“临时显示”时直接复制当前值（不延长 15 秒自动隐藏计时）；
   * - 隐藏状态同样可用：只读取一次密钥，仅写入剪贴板，不显示、不留在状态里；
   * - 请求期间弹层关闭或密钥被隐藏时，迟到的结果一律丢弃。 */
  function copySecret() {
    if (readonly) { showToast('只读模式：未检测到 Root WebUI 环境'); return Promise.resolve(false); }
    if (secret.visible && secret.value) return deliverSecret(secret.value);
    if (busy) { showToast('请等待当前操作完成'); return Promise.resolve(false); }
    if (secret.preload) {
      var ready = secret.preload;
      clearPreloadSecret();      // 值交给同步剪贴板写入后立即清除内存副本
      return deliverSecret(ready); // 仍在点击手势内，先同步调用 writeText / execCommand
    }
    busy = 'panel-secret';
    var token = secret.token;
    patchBusyUi();
    if (overlay && overlay.type === 'sheet' && overlay.kind === 'panel') renderSheet();
    return afterPaint().then(function () {
      return B.invoke('panel-secret');
    }).then(function (res) {
      busy = '';
      var value = '';
      var err = null;
      if (res.timedOut) err = { stage: 'timeout', cause: '读取密钥超时', hint: '' };
      else if (!res.ok) err = B.parseError(res.stderr, res.errno);
      else value = (B.parseKV(res.stdout) || {}).panel_secret || '';
      var cancelled = token !== secret.token;       // 期间弹层关闭/密钥隐藏：丢弃结果
      if (cancelled) value = '';
      render();
      if (overlay && overlay.type === 'sheet' && overlay.kind === 'panel') renderSheet();
      if (cancelled) return false;
      if (!value) {
        showToast(err ? errText(err, '读取密钥失败') + '，未复制' : '未返回密钥', 6000);
        return false;
      }
      return deliverSecret(value);
    });
  }
  function openPanel() {
    if (!st || !st.desired.panel) { showToast('面板控制接口已关闭'); return; }
    if (panelActual() === false) { showToast('控制接口当前未开启'); return; }
    if (st.actual.core !== 'running') { showToast('启动服务后可打开面板'); return; }
    if (B.openExternal(B.PANEL_URL)) {
      showToast('已在系统浏览器打开面板');
      closeOverlay(false);
      return;
    }
    openSheet('external');
  }

  // ── 横向 Pager ──────────────────────────────
  /* 4 页常驻在 .pager-track 里（index.html），每页是独立滚动容器：各自维护内容与 scrollTop。
   * 只重绘「当前页」与横滑将要露出的邻页（ensurePage），非活动页不重绘，
   * 这样 view-enter / 徽章等一次性动画不会在屏外的页上被提前消耗。 */
  function pageEl(i) { return (i < 0 || i >= PAGES) ? null : $('pager-page-' + i); }
  function pagerRest(i) { return 'translate3d(' + (-(i * 25)) + '%, 0, 0)'; }
  /* uiZoom：界面缩放系数（html 上 zoom: uiScale/100）。Chromium 中 touch 的 clientX/Y 与
   * getBoundingClientRect 是视觉像素，而 zoom 节点内 transform 的 px 位移会被再乘一次 zoom，
   * 所以写进 translate() 的手势像素要先除以 z，跟手比例才准确（80% 不会再只跟 80%）。 */
  function uiZoom() { var z = uiScale / SCALE_DEFAULT; return z > 0 ? z : 1; }
  /* setPagerTransform：dx 为跟手拖拽的像素位移（已按缩放换算）；保留百分比基准，任意宽度下都精确对齐页边界。 */
  /* pagerDuration：按剩余位移与松手速度动态计算落定时长（220–420ms）：
   * 剩余越远越慢，速度快则收敛更快，避免固定时长在不同距离/手速下速率突变。 */
  function pagerDuration(remPx, vx, width) {
    var base = 380 * Math.max(0.45, Math.min(1, remPx / (width || 1)));
    var boost = Math.min(140, Math.abs(vx || 0) * 110);
    return Math.round(Math.max(220, Math.min(420, base - boost)));
  }
  function setPagerTransform(i, dx, anim, dur) {
    var track = $('pager-track');
    if (!track || !track.style) return;
    track.style.transition = anim ? 'transform ' + (dur || PAGER_MS) + 'ms ' + EASE_IOS : 'none';
    track.style.transform = dx
      ? 'translate3d(calc(' + (-(i * 25)) + '% ' + (dx < 0 ? '-' : '+') + ' ' + Math.abs(dx).toFixed(2) + 'px), 0, 0)'
      : pagerRest(i);
  }
  /* flushStyle：先让拖拽最后一帧落定，再挂过渡，否则两次样式变化在同一帧合并，过渡不会播放。 */
  function flushStyle(el) { if (el && el.offsetWidth !== undefined) { void el.offsetWidth; } }
  function pagerWidth() {
    var v = $('view'), w = 0;
    if (v) {
      if (typeof v.clientWidth === 'number' && v.clientWidth) w = v.clientWidth;
      else if (typeof v.getBoundingClientRect === 'function') {
        var r = v.getBoundingClientRect();
        if (r && r.width) w = r.width;
      }
    }
    if (!w) w = window.innerWidth || 0;
    return w || 1;
  }
  function ensurePage(i) {
    if (i < 0 || i >= PAGES) return;
    if (pageSeq[i] === renderSeq) return;
    renderPage(i, false);
  }
  /* renderPage：把某一页的 HTML 写进它自己的 .pager-page，并在重建后恢复本页滚动位置与输入值。 */
  function renderPage(i, enter) {
    var el = pageEl(i);
    if (!el) return;
    var keepEnter = enterNext;
    enterNext = !!enter;
    var html;
    if (i === 0) html = renderHome();
    else if (i === 1) html = renderConfig();
    else if (i === 2) html = renderLogs();
    else html = renderSettings();
    enterNext = keepEnter;
    var keepScroll = el.scrollTop || 0;
    el.innerHTML = html;
    if (keepScroll) el.scrollTop = keepScroll;
    pageSeq[i] = renderSeq;
    if (i === 2) {
      var input = $('log-search');
      if (input) input.value = logs.query;
      var lv = $('log-level');
      if (lv) lv.value = logs.level;
      drawLogList();
    } else if (i === 3) {
      updateScaleVisual(uiScale);
      if (scaleDrag) {
        var card = $('appearance-card'), slot = $('appearance-slot');
        if (card && slot) {
          slot.style.height = (scaleDrag.rect.height / scaleDrag.startScale).toFixed(2) + 'px';
          card.classList.add('scale-fixed');
          syncScaleHost(card);
          positionScaleCard(scaleDrag);
        }
      }
    }
  }
  /* settleTab：底栏点击与横滑落定共用同一套定位 / 渲染 / 同步逻辑。
   * 落定后才更新 tab、标题、头部操作与底栏高亮，并同步日志轮询（进入日志页读一次 + 开轮询，离开即停）。 */
  function settleTab(n, opts) {
    opts = opts || {};
    n = Math.max(0, Math.min(PAGES - 1, n));
    // 横滑落定时目标页在拖动中已由 ensurePage 渲染并滑入视野，再叠 view-enter 会闪隐跳动；
    // 仅底栏点击切页（非横滑）播放一次 view-enter，首屏初始化由 boot() 单独设置。
    if (n !== tab && !opts.fromSwipe) enterNext = true;
    tab = n;
    var dur = opts.dur || PAGER_MS;
    if (opts.anim) flushStyle($('pager-track'));
    setPagerTransform(n, 0, !!opts.anim, dur);
    if (opts.fromSwipe) {
      // 横滑落定：目标页已在拖动中由 ensurePage 渲染并滑入视野，只同步标题/底栏/aria，不重建整页 DOM。
      renderChrome();
      ensurePage(n);
    } else {
      render();
    }
    if (n === 2) {
      // 滑入日志页时把读取与轮询推迟到过渡结束，避免 ksu.exec 在动画首帧打断手势动画。
      var enterLogs = function () { if (tab !== 2) return; loadLogs(true); startLogPolling(); };
      if (opts.anim) setTimeout(enterLogs, dur); else enterLogs();
    } else {
      stopLogPolling();
    }
  }
  /* syncPagerDom：标记当前页（data-active-page）并把屏外页设为 aria-hidden。 */
  function syncPagerDom() {
    var v = $('view');
    if (v && v.dataset) v.dataset.activePage = String(tab);
    for (var i = 0; i < PAGES; i++) {
      var el = pageEl(i);
      if (el && el.setAttribute) el.setAttribute('aria-hidden', i === tab ? 'false' : 'true');
    }
  }

  // ── 横滑切页手势 ────────────────────────────
  /* pagerBlocked：起点落在这些地方时不接管横滑 —— 弹层/确认弹窗打开、弹层或缩放在拖、
   * 表单控件（含设置页缩放缓条 input[type=range]）、以及横向可滚动的区域。 */
  var PAGER_BLOCK_SEL = 'input, textarea, select, [data-no-pager]';
  function isHScrollArea(el) {
    if (!el || el.scrollWidth === undefined || el.clientWidth === undefined) return false;
    if (el.scrollWidth <= el.clientWidth + 1) return false;
    if (typeof window.getComputedStyle !== 'function') return true;
    var ox = window.getComputedStyle(el).overflowX;
    return ox === 'auto' || ox === 'scroll' || ox === 'overlay';
  }
  function pagerBlocked(target) {
    if (overlay) return true;
    if (sheetDrag || scaleDrag) return true;
    if (!target || typeof target.closest !== 'function') return false;
    if (target.closest(PAGER_BLOCK_SEL)) return true;
    var node = target;
    while (node) {
      if (isHScrollArea(node)) return true;
      node = node.parentElement;
    }
    return false;
  }
  function startPagerTouch(e, t) {
    if (pagerTouch) return;
    var x = t.clientX || 0, y = t.clientY || 0;
    var ts = eventMs(e);
    pagerTouch = { x: x, y: y, dx: 0, dy: 0, lock: '', lt: ts, lx: x, vx: 0, w: pagerWidth() };
  }
  function movePagerTouch(e, t) {
    var p = pagerTouch;
    if (!p) return;
    var x = t.clientX || 0, y = t.clientY || 0;
    p.dx = x - p.x; p.dy = y - p.y;
    if (!p.lock) {
      // 8px 内不判定方向：保留轻点与微小抖动
      if (Math.abs(p.dx) < PAGER_LOCK_PX && Math.abs(p.dy) < PAGER_LOCK_PX) return;
      if (Math.abs(p.dx) > Math.abs(p.dy) * PAGER_LOCK_RATIO) {
        p.lock = 'x';
        ensurePage(p.dx < 0 ? tab + 1 : tab - 1);    // 只预渲染滑动方向那一侧，避免无谓渲染反方向长列表
      } else {
        p.lock = 'y'; return;                        // 纵向为主：放行页面滚动
      }
    }
    if (p.lock !== 'x') return;
    var dx = p.dx;
    // 首尾越界：橡皮筋阻尼
    if ((tab === 0 && dx > 0) || (tab === PAGES - 1 && dx < 0)) dx = dx * PAGER_RUBBER;
    setPagerTransform(tab, dx / uiZoom(), false);
    var ts = eventMs(e);
    if (ts > p.lt) { p.vx = (x - p.lx) / (ts - p.lt); p.lt = ts; p.lx = x; }
    clickGuard = Date.now() + PAGER_CLICK_GUARD;     // 横滑后短暂屏蔽合成 click，避免误触行内按钮
    if (e.cancelable && typeof e.preventDefault === 'function') e.preventDefault();
  }
  /* endPagerTouch：|dx| > 屏宽 25% 或 |vx| > 0.45px/ms 切到邻页（带过渡），否则回弹；首尾越界只回弹。 */
  function endPagerTouch(e, cancelled) {
    var p = pagerTouch;
    pagerTouch = null;
    if (!p || p.lock !== 'x') return;
    if (cancelled) { settleBack(); return; }
    if (e && eventMs(e) - p.lt > 100) p.vx = 0;      // 松手前已停住：不算甩动
    var w = p.w || pagerWidth();
    var far = Math.abs(p.dx) > w * PAGER_DIST_RATIO;
    var fast = Math.abs(p.vx) > PAGER_VELOCITY;
    var target = tab;
    if (far || fast) {
      target = tab + (p.dx < 0 ? 1 : -1);
      if (target < 0 || target > PAGES - 1) target = tab;   // 首尾越界：回弹
    }
    if (target === tab) { settleBack(); return; }
    clickGuard = Date.now() + PAGER_CLICK_GUARD;
    var remPx = Math.max(0, w - Math.abs(p.dx));
    settleTab(target, { anim: true, fromSwipe: true, dur: pagerDuration(remPx, p.vx, w) });
  }
  /* settleBack：未达阈值 / 越界 / 手势取消 —— 过渡回当前页。 */
  function settleBack() {
    flushStyle($('pager-track'));
    setPagerTransform(tab, 0, true);
  }
  function cancelPagerTouch() { endPagerTouch(null, true); }

  // ── 渲染入口 ────────────────────────────────
  function renderChrome() {
    document.documentElement.classList.toggle('dark', dark);
    $('page-title').textContent = TABS[tab].title;
    var refreshing = busy === 'refresh' || busy === 'doctor';
    var showRefresh = tab === 0 || tab === 2;
    $('head-actions').innerHTML =
      '<button type="button" class="tool-btn" data-action="theme" aria-label="' + (dark ? '切换到浅色模式' : '切换到深色模式') + '">' + icon(dark ? 'sun-fill' : 'moon-fill') + '</button>' +
      (showRefresh ? '<button type="button" class="tool-btn refresh ' + (refreshing ? 'spin' : '') + '" data-action="refresh" aria-label="刷新" ' + (busy ? 'disabled' : '') + '>' + icon('arrow-clockwise-fill') + '</button>' : '');
    $('tabbar').innerHTML = TABS.map(function (x, i) {
      return '<button type="button" class="tab-btn ' + (i === tab ? 'active' : '') + '" data-tab="' + i + '"' + (i === tab ? ' aria-current="page"' : '') + '>' + icon(x.icon) + '<span>' + x.title + '</span></button>';
    }).join('');
    syncBusyBar();
    syncPagerDom();
  }
  function render() {
    renderSeq++;
    renderChrome();
    renderPage(tab, enterNext);
    enterNext = false;               // view-enter 只在切页的那一次渲染生效
  }
  function refresh() {
    if (busy) { showToast('请等待当前操作完成'); return; }
    if (tab === 2) {
      if (readonly) { showToast('只读模式：未检测到 Root WebUI 环境'); return; }
      busy = 'logs';
      render();
      afterPaint().then(function () { return loadLogs(true); }).then(function () { busy = ''; logs.fresh = false; render(); showToast('日志已刷新'); });
      return;
    }
    if (readonly) { showToast('只读模式：未检测到 Root WebUI 环境'); return; }
    busy = 'refresh';
    render();
    afterPaint().then(function () { return refreshAll(); }).then(function () {
      busy = '';
      render();
      // 刷新后同步重绘已打开的弹层，避免弹层继续显示旧的 desired/actual 值。
      if (overlay && overlay.type === 'sheet') renderSheet();
      var v = viewInfo();
      if (v.health === 'ok') showToast('已核验：' + (v.title || '运行正常'));
      else if (v.health === 'stopped') showToast('已核验：服务已停止');
      else if (v.health === 'core_only') showToast('已核验：仅核心运行');
      else if (v.health === 'degraded' || v.health === 'unknown') showToast('已核验：' + (v.subtitle || v.title));
      else showToast('已核验：' + v.title);
    });
  }

  // ── 事件分发 ────────────────────────────────
  document.addEventListener('click', function (e) {
    // 横滑/下滑后浏览器可能补发一次 click：短时间内丢弃，避免误触行内按钮
    if (clickGuard && Date.now() < clickGuard) { clickGuard = 0; return; }
    var tabBtn = e.target.closest('[data-tab]');
    if (tabBtn) { goTab(Number(tabBtn.dataset.tab)); return; }
    var catBtn = e.target.closest('[data-log-cat]');
    if (catBtn) {
      logs.cat = catBtn.dataset.logCat;
      logs.query = '';
      logs.fresh = false;
      render();
      loadLogs(true);
      return;
    }
    var logBtn = e.target.closest('[data-log-action]');
    if (logBtn) {
      if (logBtn.disabled) return;
      var act = logBtn.dataset.logAction;
      if (act === 'follow') {
        logs.follow = !logs.follow;
        render();
        if (logs.follow) drawLogList();
      } else if (act === 'copy') {
        var list = visibleLogs();
        if (list.length) copyText(list.map(function (x) { return (x.time ? x.time + ' ' : '') + (x.level ? x.level + ' ' : '') + x.msg; }).join('\n'));
      } else if (act === 'clear') {
        confirmDialog({
          title: '清空当前显示？',
          message: '仅清空本页已加载的日志显示，磁盘上的日志文件不会被删除。',
          confirmLabel: '清空',
          danger: true,
          onConfirm: function () {
            logs.data[logs.cat] = [];
            logs.fresh = false;
            logs.error = '';
            render();
            showToast('已清空本页日志显示');
          }
        });
      }
      return;
    }
    var btn = e.target.closest('[data-action]');
    if (!btn || btn.disabled) return;
    var a = btn.dataset.action;
    var alwaysAllowed = a === 'theme' || a === 'resetScale' || a === 'closeSheet' || a === 'cancelConfirm' || a === 'acceptConfirm' ||
      a === 'sourceSheet' || a === 'coreSheet' || a === 'panelSheet' || a === 'scopeSheet' || a === 'modeSheet' ||
      a === 'diagSheet' || a === 'aboutSheet' || a === 'noop';
    if (busy && !alwaysAllowed) { showToast('请等待当前操作完成'); return; }
    if (a === 'theme') { dark = !dark; render(); return; }
    if (a === 'noop') return;
    if (a === 'resetScale') {
      if (uiScale !== SCALE_DEFAULT) { setUiScale(SCALE_DEFAULT, true); showToast('已恢复默认缩放'); render(); }
      return;
    }
    if (a === 'closeSheet') {
      if (sheetWriteBusy()) { showToast('操作进行中，请等待完成'); return; }
      closeOverlay(); return;
    }
    if (a === 'cancelConfirm') { cancelConfirm(); return; }
    if (a === 'acceptConfirm') { acceptConfirm(); return; }
    if (a.indexOf('copy:') === 0) {
      var key = a.slice(5);
      var table = {
        core: (core.info && core.info.path) || B.CORE_PATH,
        ui: B.UI_PATH, panel: B.PANEL_URL
      };
      copyText(table[key] || '');
      return;
    }
    if (a.indexOf('mode:') === 0) {
      var wantMode = a.slice(5);
      if (readonly) { showToast('只读模式：未检测到 Root WebUI 环境'); return; }
      if (!Object.prototype.hasOwnProperty.call(B.MODE_LABELS, wantMode)) return;
      // 管理器会再次校验；这里先按 status 拦下，避免运行中误操作。
      if (serviceRunning()) { showToast('请先停止服务再切换透明代理模式', 5000); return; }
      if (wantMode === modeOf()) { showToast('当前已是' + (B.MODE_LABELS[wantMode] || wantMode)); return; }
      write('mode', 'mode', wantMode, {
        target: a,
        toast: wantMode === 'hybrid' ? '已切换为混合模式（hybrid）' : '已切换为 TPROXY 模式（tproxy）'
      });
      return;
    }
    if (a.indexOf('corePick:') === 0) {
      var pickIdx = Number(a.slice(9));
      if (!Number.isFinite(pickIdx) || pickIdx < 0 || pickIdx >= corePick.items.length) return;
      corePick.index = pickIdx;
      if (overlay && overlay.type === 'sheet' && overlay.kind === 'core') renderSheet();
      return;
    }
    if (a.indexOf('scope:') === 0) {
      var next = a.slice(6);
      if (readonly) { showToast('只读模式：未检测到 Root WebUI 环境'); return; }
      if (next === 'off') {
        // 先在弹层内显示该行的加载态，回读确认成功后再关闭弹层（失败留在弹层展示原因）。
        write('scope', 'scope', 'off', { toast: '透明接管已关闭', target: a }).then(function (r) {
          if (r && r.ok) closeOverlay(false);
        });
        return;
      }
      if (next === 'all') {
        confirmDialog({
          title: '接管全部应用？',
          message: '接管应用的 TCP、UDP 和系统普通 DNS 流量，保留必要系统例外。',
          confirmLabel: '确认接管',
          onCancel: function () { openSheet('scope'); },
          onConfirm: function () {
            write('scope', 'scope', 'all', {
              target: 'scope:all',
              toast: function (res, verdict) {
                return verdict && verdict.pending ? '接管范围已保存，启动服务后生效' : '已接管全部应用';
              }
            });
          }
        });
        return;
      }
      if (next === 'some' || next === 'exclude') {
        apps.pick = next === 'exclude' ? 'exclude' : 'uid';
        apps.mode = 'idle'; apps.query = ''; apps.manual = ''; apps.dropped = 0; apps.selected = [];
        openSheet('apps');
        probeApps();
        drawApps();
        return;
      }
      return;
    }
    if (a.indexOf('appToggle:') === 0) {
      var idx = Number(a.slice(10));
      var app = apps.list[idx];
      if (!app) return;
      var at = -1;
      apps.selected.forEach(function (x, i) { if (x.package === app.package && x.uid === app.uid) at = i; });
      if (at >= 0) apps.selected.splice(at, 1); else apps.selected.push(app);
      drawApps();
      return;
    }
    switch (a) {
      case 'refresh': refresh(); break;
      case 'start': startService(); break;
      case 'stop': stopService(); break;
      case 'restart': restartService(); break;
      case 'recover': recoverService('home'); break;
      case 'retry': retryTakeover(); break;
      case 'rollbackConfig': rollbackConfig(); break;
      case 'rollbackCore': rollbackCore(); break;
      case 'configCheck': configCheck(); break;
      case 'update': updateConfig(); break;
      case 'saveSource': saveSource(); break;
      case 'applyApps': applyApps(); break;
      case 'applyManualApps': applyManualApps(); break;
      case 'toggleBoot': toggle('autostart', 'autostart', st && st.desired.autostart, '已开启开机自启', '已关闭开机自启'); break;
      case 'toggleAuto': toggle('auto-update', 'auto-update', st && st.desired.autoUpdate, '已开启自动更新', '已关闭自动更新'); break;
      case 'saveAutoInterval': saveAutoInterval(); break;
      case 'pickAutoInterval': {
        var picked = btn.getAttribute('data-val') || String(UPDATE_DEFAULT);
        var intervalInput = $('auto-interval-input');
        if (intervalInput) intervalInput.value = picked;
        intervalDraft = picked;
        var chips = document.querySelectorAll('.interval-presets .chip');
        for (var ci = 0; ci < chips.length; ci++) {
          chips[ci].classList.toggle('active', chips[ci].getAttribute('data-val') === picked);
        }
        break;
      }
      case 'togglePanel': toggle('panel', 'panel', st && st.desired.panel, '已开启外部面板', '已关闭外部面板'); break;
      case 'toggleTether':
        toggle('tether', 'tether', tetherOn(), '已开启热点 / USB 共享', '已关闭热点 / USB 共享');
        break;
      case 'recheckCore': recheckCore(); break;
      case 'scanCoreList': loadCoreList(true); break;
      case 'installCore': installCore(); break;
      case 'runDoctor': runDoctor(); break;
      case 'runProbe': runProbe(); break;
      case 'revealSecret': revealSecret(); break;
      case 'copySecret': copySecret(); break;
      case 'modeSheet': openSheet('mode'); break;
      case 'openPanel': openPanel(); break;
      case 'diagLogs':
        closeOverlay(false);
        logs.cat = 'net'; logs.level = 'all'; logs.query = ''; logs.fresh = false;
        goTab(2);
        break;
      case 'goConfig': closeOverlay(false); goTab(1); break;
      case 'coreSheet': openSheet('core'); loadCoreList(); break;
      case 'panelSheet': openSheet('panel'); syncStatus(); break;
      case 'scopeSheet': openSheet('scope'); syncStatus(); break;
      case 'sourceSheet': openSheet('source'); break;
      case 'diagSheet':
        openSheet('diag');
        if (!doctor) runDoctor();
        break;
      case 'aboutSheet': openSheet('about'); break;
      case 'toggleSourceVis': {
        var inp = $('source-input');
        if (!inp) break;
        var reveal = inp.type === 'password';
        inp.type = reveal ? 'text' : 'password';
        var eye = $('sheet-panel').querySelector('[data-action="toggleSourceVis"]');
        if (eye) {
          eye.innerHTML = icon(reveal ? 'eye-slash-fill' : 'eye-fill');
          eye.setAttribute('aria-label', reveal ? '隐藏链接' : '显示链接');
        }
        inp.focus();
        break;
      }
      case 'selectCopy': {
        var ta = $('copy-area');
        if (ta) { ta.focus(); ta.select(); ta.setSelectionRange(0, ta.value.length); showToast('已全选，请长按复制'); }
        break;
      }
      default: break;
    }
  });

  document.addEventListener('input', function (e) {
    var el = e.target;
    if (!el || !el.id) return;
    if (el.id === 'source-input') {
      el.setAttribute('aria-invalid', 'false');
      var er = $('source-error');
      if (er) er.textContent = '';
    } else if (el.id === 'log-search') {
      logs.query = el.value;
      drawLogList();
    } else if (el.id === 'app-search') {
      apps.query = el.value;
      drawApps();
    } else if (el.id === 'core-sha-input') {
      corePick.sha = el.value;
    } else if (el.id === 'auto-interval-input') {
      intervalDraft = el.value;
    } else if (el.id === 'ui-scale-range') {
      setUiScale(B.normalizeScale(el.value), true);
    }
  });

  document.addEventListener('change', function (e) {
    if (!e.target) return;
    if (e.target.id === 'log-level') {
      logs.level = e.target.value;
      logs.fresh = false;
      loadLogs(true);
    } else if (e.target.id === 'ui-scale-range') {
      setUiScale(B.normalizeScale(e.target.value), true);
    }
  });

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && overlay) {
      e.preventDefault();
      if (overlay.type === 'confirm') cancelConfirm();
      else if (!sheetWriteBusy()) closeOverlay();
      return;
    }
    if (overlay && e.key === 'Enter' && e.target && e.target.id === 'source-input') {
      e.preventDefault();
      saveSource();
      return;
    }
    if (!overlay || e.key !== 'Tab') return;
    var root = overlay.type === 'confirm' ? $('confirm-panel') : $('sheet-panel');
    var list = Array.prototype.slice.call(root.querySelectorAll('button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea, [tabindex="0"]'))
      .filter(function (el) { return el.offsetParent !== null; });
    if (!list.length) return;
    var first = list[0], last = list[list.length - 1];
    if (e.shiftKey && (document.activeElement === first || !root.contains(document.activeElement))) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && (document.activeElement === last || !root.contains(document.activeElement))) { e.preventDefault(); first.focus(); }
  });

  $('scrim').addEventListener('click', function () {
    if (!overlay) return;
    if (overlay.type === 'confirm') { cancelConfirm(); return; }
    if (sheetWriteBusy()) return;      // 弹层内写操作进行中：点遮罩不关闭，保持输入与反馈
    closeOverlay();
  });

  // ── 触摸手势：横滑切页 + Sheet 下拉关闭（统一委托到 document，弹层重建后无需重挂） ──
  document.addEventListener('touchstart', function (e) {
    if (e.touches && e.touches.length > 1) return;      // 多指（缩放等）不参与
    var t = e.touches && e.touches[0];
    if (!t) return;
    if (overlay && overlay.type === 'sheet') startSheetTouch(e, t);
    if (!sheetDrag && !pagerBlocked(e.target)) startPagerTouch(e, t);
  }, { passive: true });
  document.addEventListener('touchmove', function (e) {
    if (e.touches && e.touches.length > 1) { cancelPagerTouch(); cancelSheetTouch(); return; }
    var t = e.touches && e.touches[0];
    if (!t) return;
    moveSheetTouch(e, t);
    movePagerTouch(e, t);
  }, { passive: false });
  document.addEventListener('touchend', function (e) {
    endPagerTouch(e, false);
    if (sheetDrag) endSheetTouch(e, false);
  }, { passive: true });
  document.addEventListener('touchcancel', function () {
    cancelPagerTouch();
    cancelSheetTouch();
  }, { passive: true });

  document.addEventListener('pointerdown', function (e) {
    if (e.target && e.target.id === 'ui-scale-range') beginScaleDrag(e);
  });
  document.addEventListener('pointerup', endScaleDrag);
  document.addEventListener('pointercancel', endScaleDrag);
  window.addEventListener('blur', endScaleDrag);
  window.addEventListener('resize', function () {
    updateViewportMetrics();
    if (scaleDrag) positionScaleCard(scaleDrag);
    updateScaleVisual(uiScale);
  });
  if (window.visualViewport) {
    window.visualViewport.addEventListener('resize', function () { updateViewportMetrics(); updateScaleVisual(uiScale); });
  }
  // 日志只在本页可见时读取：切到后台立即停止轮询。
  document.addEventListener('visibilitychange', function () {
    if (document.hidden) { stopLogPolling(); }
    else if (tab === 2 && !readonly) { loadLogs(true); startLogPolling(); }
  });

  // ── 启动 ────────────────────────────────────
  function boot() {
    var q = new URLSearchParams(location.search);
    if (q.get('dark') === '1') dark = true;
    else if (q.get('dark') === '0') dark = false;
    else dark = !!(window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
    if (/^[0-3]$/.test(q.get('page') || '')) tab = Number(q.get('page'));
    var cached = null;
    try { cached = localStorage.getItem(SCALE_KEY); } catch (e) { cached = null; }
    applyUiScale(uiScale);
    setPagerTransform(tab, 0, false);  // ?page=N 直接进入对应页时不播放滑动过渡
    enterNext = true;                // 首屏进入播放一次 view-enter
    render();
    if (readonly) return;
    // 缩放初始化：无本地缓存时采用管理器的 ui_scale；有缓存则本地即时生效并回写一致值。
    B.invoke('ui-scale', 'get').then(function (res) {
      if (!res.ok) return;
      var kv = B.parseKV(res.stdout);
      var remote = B.normalizeScale(kv.ui_scale);
      if (cached === null || cached === undefined || cached === '') {
        applyUiScale(remote);
        render();
      } else if (remote !== uiScale) {
        setUiScale(uiScale, true);
      }
    }).then(function () {
      return refreshAll();
    }).then(function () {
      render();
      if (tab === 2) { loadLogs(true); startLogPolling(); }
    });
  }

  boot();
})();
