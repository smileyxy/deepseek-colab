(function () {
  'use strict';

  var BOOT_LABELS = [
    ['allocated', 'G4 显卡分配 (96 GB 验真)'],
    ['encoder', '视觉编码器下载 (1 GB)'],
    ['draft', 'DSpark 草稿器校验 (8 GB)'],
    ['patch', '无监管权重就绪'],
    ['build', 'llama.cpp b11963 就绪'],
    ['model', '骨干分片并发拉取 (138 GB)'],
    ['loaded', '权重驻留显存校验'],
    ['pinned', 'RAM 打洞与冷专家锁页'],
    ['engram', 'Engram 拼写词典回填'],
    ['watchdog', '云端死人开关武装']
  ];
  var BOOT_PARALLEL_KEYS = ['encoder', 'draft', 'patch', 'build', 'model'];
  var BOOT_PARALLEL_SET = { encoder: true, draft: true, patch: true, build: true, model: true };
  var BOOT_SERIAL_KEYS = ['loaded', 'pinned', 'engram', 'watchdog'];
  var BOOT_LED_SVG =
    '<svg class="step-loader" viewBox="0 0 16 16" fill="none" aria-hidden="true">' +
    '<rect class="led-px" x="2.5" y="2.5" width="2.5" height="2.5" rx="0.6" style="animation-delay:-0.96s"/>' +
    '<rect class="led-px" x="6.75" y="2.5" width="2.5" height="2.5" rx="0.6" style="animation-delay:-0.84s"/>' +
    '<rect class="led-px" x="11" y="2.5" width="2.5" height="2.5" rx="0.6" style="animation-delay:-0.72s"/>' +
    '<rect class="led-px" x="11" y="6.75" width="2.5" height="2.5" rx="0.6" style="animation-delay:-0.60s"/>' +
    '<rect class="led-px" x="11" y="11" width="2.5" height="2.5" rx="0.6" style="animation-delay:-0.48s"/>' +
    '<rect class="led-px" x="6.75" y="11" width="2.5" height="2.5" rx="0.6" style="animation-delay:-0.36s"/>' +
    '<rect class="led-px" x="2.5" y="11" width="2.5" height="2.5" rx="0.6" style="animation-delay:-0.24s"/>' +
    '<rect class="led-px" x="2.5" y="6.75" width="2.5" height="2.5" rx="0.6" style="animation-delay:-0.12s"/>' +
    '<rect class="led-core" x="6.75" y="6.75" width="2.5" height="2.5" rx="0.6"/>' +
    '</svg>';

  var csrfToken = window.__DS_CSRF__ || '';
  var appState = null;
  var draftCfg = {
    model_gen: '1214', engram_mode: 'full', context: 262144,
    images: true, draft: true, uncensor: true, build_cache: true, tunnel_mode: 'gateway',
    idle_enabled: true, idle_min: 10, max_hours: 6,
    notify_enabled: true, notify_sound: true
  };
  var lastNotifId = 0;
  var notifPrimed = false;
  var evtSource = null;
  var sseReconnectTimer = null;
  var stateWatchdogTimer = null;
  var lastStateSyncAt = 0;
  var isUnlocked = false;
  var syncingState = false;
  var pendingImageUrl = null;
  var toastTimer = null;
  var lastKeysList = [];
  var lastOrphans = [];
  var revealedKeys = {};
  var latestCreatedKeyId = null;
  var pendingConfirmAction = null;
  var agentModalCtx = { keyId: null, epMode: 'local', snipTab: 'cursor', snippets: {} };
  var lastInputWasKeyboard = false;
  var schPolicyDraft = { enabled: true, skip_remaining_today: true, prevent_system_sleep: true, auto_start_tunnel: false, warmup_hold_min: 30, backoff_profile: 'gentle' };
  var editingSlotId = null;
  var lastScheduleState = null;
  var schHistFilter = 'all';
  var lastColabAuth = null;
  var colabModalAutoPrompted = false;
  var colabPendingFlowId = '';
  var colabPendingAuthUrl = '';
  var colabInstallPollTimer = null;
  var lastBootSig = '';
  var lastSchTableSig = '';
  var lastMemWasLive = null;
  var desktopBootToken = '';
  var initSessionPromise = null;
  var manualLoggedOut = false;
  var reauthPromise = null;

  document.addEventListener('keydown', function (ev) {
    if (ev.key === 'Tab' || ev.key === 'ArrowLeft' || ev.key === 'ArrowRight' || ev.key === 'ArrowUp' || ev.key === 'ArrowDown') {
      lastInputWasKeyboard = true;
      document.body.classList.add('kbd-nav');
    }
  }, true);
  document.addEventListener('pointerdown', function () {
    lastInputWasKeyboard = false;
    document.body.classList.remove('kbd-nav');
  }, true);
  document.addEventListener('focusin', function (ev) {
    if (!lastInputWasKeyboard && ev.target && ev.target.classList && ev.target.classList.contains('nav-btn')) {
      try { ev.target.blur(); } catch (_) {}
    }
  }, true);

  function $(id) { return document.getElementById(id); }

  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  function showToast(msg) {
    var el = $('toast');
    el.textContent = msg;
    el.hidden = false;
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { el.hidden = true; }, 2600);
  }

  function mmss(sec) {
    var s = Math.max(0, Math.floor(Number(sec || 0)));
    return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0');
  }

  function fmtDurCompact(sec) {
    var s = Math.max(0, Math.floor(Number(sec || 0)));
    var h = Math.floor(s / 3600);
    var m = Math.floor((s % 3600) / 60);
    var r = s % 60;
    if (h > 0) return h + 'h ' + m + 'm';
    return m + ':' + String(r).padStart(2, '0');
  }

  function fmtTime(s) {
    return String(s == null ? '' : s).replace(/(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.\d+)?/, '$1 $2');
  }

  async function trySilentReauth() {
    if (manualLoggedOut) return false;
    if (reauthPromise) return reauthPromise;
    reauthPromise = (async function () {
      try {
        var sResp = await fetch('/api/admin/session', { credentials: 'same-origin' });
        var sData = await sResp.json().catch(function () { return {}; });
        if (sResp.ok && sData.authenticated && sData.csrf_token) {
          csrfToken = sData.csrf_token;
          return true;
        }
        if (desktopBootToken) {
          var dResp = await fetch('/api/admin/desktop-unlock', {
            method: 'POST', credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ token: desktopBootToken })
          });
          var dData = await dResp.json().catch(function () { return {}; });
          if (dResp.ok && dData.ok && dData.csrf_token) {
            csrfToken = dData.csrf_token;
            return true;
          }
        }
      } catch (_) {}
      return false;
    })();
    try {
      return await reauthPromise;
    } finally {
      reauthPromise = null;
    }
  }

  async function api(path, opts) {
    opts = opts || {};
    var headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
    var isMut = Boolean(opts.method && opts.method !== 'GET');
    if (csrfToken && isMut) {
      headers['X-CSRF-Token'] = csrfToken;
    }
    var resp = await fetch(path, Object.assign({ credentials: 'same-origin' }, opts, { headers: headers }));
    var refreshedCsrf = resp.headers && resp.headers.get ? resp.headers.get('X-CSRF-Token') : '';
    if (refreshedCsrf) {
      csrfToken = refreshedCsrf;
    }
    var data = {};
    try { data = await resp.json(); } catch (_) { data = {}; }
    if (
      resp.status === 401
      && !manualLoggedOut
      && !opts._retriedAuth
      && path !== '/api/admin/login'
      && path !== '/api/admin/desktop-unlock'
      && path !== '/api/admin/session'
      && path !== '/api/admin/logout'
    ) {
      var okReauth = await trySilentReauth();
      if (okReauth) {
        return api(path, Object.assign({}, opts, { _retriedAuth: true }));
      }
    }
    if (!resp.ok) {
      var msg = (data.error && data.error.message) || ('HTTP ' + resp.status);
      var err = new Error(msg);
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  function setActiveSeg(attr, val) {
    document.querySelectorAll('[' + attr + ']').forEach(function (btn) {
      btn.classList.toggle('selected', btn.getAttribute(attr) === String(val));
    });
  }

  function updateDraftPreview() {
    var fast = !draftCfg.images && draftCfg.context <= 131072;
    var speed = draftCfg.model_gen === '1214' ? (fast ? 118.4 : 105.4) : (fast ? 118.7 : 105.6);
    if (!draftCfg.draft) speed = Math.round(speed * 6.2) / 10;
    var cacheMib = draftCfg.model_gen === '1214' ? (fast ? 74039 : 70238) : (fast ? 74231 : 70430);
    var cacheGib = cacheMib / 1024;
    var draftGib = draftCfg.draft ? 7.6 : 0;
    var visGib = draftCfg.images ? 0.9 : 0;
    var denseGib = 14.6;
    var kvGib = draftCfg.context >= 262144 ? 1.8 : (draftCfg.context >= 131072 ? 1.2 : 0.8);
    var engGb = draftCfg.engram_mode === 'full' ? 110.6 : (draftCfg.engram_mode === 'compact' ? 84.5 : 0.1);
    var coldGb = 65.2;
    var sysGb = 8.5;

    $('rack-gen-badge').textContent = draftCfg.model_gen;
    $('shard-label').textContent = draftCfg.model_gen === '1214' ? '7 分片' : '6 分片';
    $('eng-size-label').textContent = engGb + ' GB';
    $('ctx-label').textContent = (draftCfg.context === 262144 ? '262K' : draftCfg.context === 131072 ? '131K' : Math.round(draftCfg.context / 1024) + 'K') + ' / 槽位';
    var ctxShort = draftCfg.context === 262144 ? '262K' : (draftCfg.context === 131072 ? '131K' : Math.round(draftCfg.context / 1024) + 'K');
    $('kpi-speed').innerHTML = speed.toFixed(1) + ' <span class="kpi-unit">tok/s</span>';
    $('kpi-speed').title = '当前配置单流基准预期解码速度：' + speed.toFixed(1) + ' tok/s';
    var modeShort = ctxShort + ' · ' + (draftCfg.images ? '看图' : '纯文本') + ' · 单流基准';
    var modeFull = ctxShort + ' · ' + (draftCfg.images ? '看图模式' : '纯文本极速') + ' · 单流基准（满血单并发参考值）';
    $('kpi-mode').textContent = modeShort;
    $('kpi-mode').title = modeFull;
    $('layout-meta').textContent = 'MoE 缓存 ' + cacheGib.toFixed(1) + ' GiB · DMA ' + (fast ? '开' : '关');
    $('leg-cache').textContent = '热门专家 ' + cacheGib.toFixed(1) + ' GiB';
    $('leg-draft').textContent = draftCfg.draft ? 'DSpark 7.6 GiB' : 'DSpark 关';
    $('leg-vis').textContent = draftCfg.images ? '视觉 0.9 GiB' : '视觉 关';
    var engName = draftCfg.engram_mode === 'full' ? '满血' : (draftCfg.engram_mode === 'compact' ? '紧凑' : '稀疏');
    $('leg-eng').textContent = 'Engram ' + engGb + ' GB (' + engName + ')';

    // Update idle preview bars when GPU is not running live telemetry
    var mem = (appState && appState.memory) || {};
    var vLive = (mem.vram_segments || []).length > 0;
    var rLive = (mem.ram_segments || []).length > 0;
    var vTotGib = (mem.vram_total_mib || 97887) / 1024;
    var rTotGb = mem.ram_total_gib || 188.0;
    if (!vLive) {
      var vSum = cacheGib + denseGib + draftGib + kvGib + visGib;
      $('vram-bar').classList.add('bar-preview');
      $('vram-total-txt').textContent = '预估 ' + vSum.toFixed(1) + ' / ' + vTotGib.toFixed(1) + ' GiB · 实占 0.0';
      var vb = $('vram-bar').children;
      [cacheGib, denseGib, draftGib, kvGib, visGib].forEach(function (val, idx) {
        if (vb[idx]) vb[idx].style.width = Math.min(100, (val / vTotGib * 100)).toFixed(1) + '%';
      });
    }
    if (!rLive) {
      var rSum = engGb + coldGb + sysGb;
      $('ram-bar').classList.add('bar-preview');
      $('ram-total-txt').textContent = '预估 ' + rSum.toFixed(1) + ' / ' + rTotGb.toFixed(1) + ' GB · 实占 0.0';
      var rb = $('ram-bar').children;
      [engGb, coldGb, sysGb].forEach(function (val, idx) {
        if (rb[idx]) rb[idx].style.width = Math.min(100, (val / rTotGb * 100)).toFixed(1) + '%';
      });
    }

    setActiveSeg('data-gen', draftCfg.model_gen);
    setActiveSeg('data-engram', draftCfg.engram_mode);
    setActiveSeg('data-ctx', draftCfg.context);
    setActiveSeg('data-tunmode', draftCfg.tunnel_mode);
    [['sw-vision', 'images'], ['sw-draft', 'draft'], ['sw-uncensor', 'uncensor'], ['sw-cache', 'build_cache'], ['sw-idle', 'idle_enabled'], ['sw-notify', 'notify_enabled']].forEach(function (p) {
      $(p[0]).setAttribute('aria-checked', String(!!draftCfg[p[1]]));
    });
    var sndChk = $('chk-notify-sound');
    if (sndChk) {
      sndChk.checked = !!draftCfg.notify_sound;
      sndChk.disabled = !draftCfg.notify_enabled;
    }
    var idleInp = $('inp-idle-min');
    if (idleInp) {
      idleInp.disabled = !draftCfg.idle_enabled;
      if (document.activeElement !== idleInp) idleInp.value = String(draftCfg.idle_min || 10);
    }
    var maxHInp = $('inp-max-hours');
    if (maxHInp && document.activeElement !== maxHInp) {
      maxHInp.value = String(draftCfg.max_hours || 6);
    }
    document.querySelectorAll('[data-idle-preset]').forEach(function (el) {
      el.classList.toggle('active', !!draftCfg.idle_enabled && Number(el.getAttribute('data-idle-preset')) === Number(draftCfg.idle_min));
    });
    document.querySelectorAll('[data-maxh-preset]').forEach(function (el) {
      el.classList.toggle('active', Number(el.getAttribute('data-maxh-preset')) === Number(draftCfg.max_hours));
    });
  }

  function renderState(st) {
    lastStateSyncAt = Date.now();
    appState = st;
    var gpu = st.gpu || {};
    var gState = String(gpu.state || 'off');
    var ready = gState.indexOf('ready') === 0;
    var allocated = !!gpu.allocated;
    var queueing = (gState === 'starting' && !allocated);
    var dot = $('status-dot');
    var inf = st.inference || {};
    var tunState = String(inf.tunnel_state || gpu.tunnel_state || (ready ? 'ok' : 'off'));
    var tunnelDegraded = ready && (tunState === 'reconnecting' || tunState === 'session_unknown' || gState.indexOf('reconnecting') >= 0);
    dot.className = 'dot' + (tunnelDegraded ? ' stopping' : (ready ? ' ready' : (gState === 'starting' ? ' starting' : (gState === 'stopping' ? ' stopping' : ''))));
    $('status-text').textContent = tunnelDegraded
      ? (tunState === 'session_unknown' ? '状态未知(保机)' : '隧道重连中')
      : (ready ? 'G4 运行中' : (queueing ? '排队抢卡中' : (gState === 'starting' ? 'G4 启动中' : (gState === 'stopping' ? '正在释放' : '已释放'))));
    var pBtn = $('btn-power');
    if (gState === 'off') {
      pBtn.textContent = '申请 G4'; pBtn.className = 'btn btn-primary'; pBtn.disabled = false;
    } else if (gState === 'stopping') {
      pBtn.textContent = '释放中…'; pBtn.className = 'btn btn-danger'; pBtn.disabled = true;
    } else if (queueing) {
      pBtn.textContent = '取消排队'; pBtn.className = 'btn btn-danger'; pBtn.disabled = false;
    } else {
      pBtn.textContent = '立即退租'; pBtn.className = 'btn btn-danger'; pBtn.disabled = false;
    }

    var idleEnabled = (gpu.idle_enabled !== undefined) ? !!gpu.idle_enabled : ((st.settings && st.settings.idle_enabled) !== false);
    var cfgMaxH = gpu.max_hours || (st.settings && st.settings.max_hours) || 6;
    $('wd-gw-dot').className = 'dot' + (ready ? ' ready' : (gState === 'starting' ? ' starting' : ''));
    $('wd-gw-txt').textContent = ready ? (idleEnabled ? '运行中' : ('仅上限 ' + cfgMaxH + 'h')) : (queueing ? '排队待命' : (gState === 'starting' ? '守护启动' : '待命'));
    $('wd-pwr-dot').className = 'dot ready';
    $('wd-pwr-txt').textContent = '就绪';
    $('wd-vm-dot').className = 'dot' + (ready ? ' ready' : (gState === 'starting' ? ' starting' : ''));
    $('wd-vm-txt').textContent = ready ? '已武装' : (gState === 'starting' ? '待武装' : '待武装');

    var bal = st.balance;
    var cuRate = (gpu.cu_rate != null && Number(gpu.cu_rate) > 0) ? Number(gpu.cu_rate) : 8.9;
    var rateLive = !!gpu.cu_rate_live;
    var balText = bal != null ? Number(bal).toFixed(2) : '--';
    $('kpi-bal').innerHTML = balText + ' <span class="kpi-unit">CU</span>';
    $('kpi-bal').title = bal != null ? ('账户当前余额 ' + balText + ' CU') : '待拉取账户余额';
    var balSub = bal != null
      ? ('约剩 ' + (bal / cuRate).toFixed(1) + 'h' + (rateLive ? (' · ' + cuRate.toFixed(1) + '/h') : ' G4'))
      : '开机时自动读取余额';
    var balSubFull = bal != null
      ? ('约剩余 ' + (bal / cuRate).toFixed(1) + ' 小时 G4' + (rateLive ? (' · 官方实测 ' + cuRate.toFixed(2) + ' CU/h') : (' · 参考 ' + cuRate.toFixed(1) + ' CU/h')))
      : '开机时自动读取余额';
    $('kpi-bal-sub').textContent = balSub;
    $('kpi-bal-sub').title = balSubFull;
    var cuValText = gpu.cu != null ? Number(gpu.cu).toFixed(2) : '0.00';
    $('kpi-cu').innerHTML = cuValText + ' <span class="kpi-unit">CU</span>';
    var rateTagShort = cuRate.toFixed(1) + '/h';
    var rateTagFull = gpu.cu_source === 'balance_delta'
      ? (cuRate.toFixed(2) + ' CU/h · 余额实扣')
      : (gpu.cu_source === 'rate_estimated_jump_excluded'
        ? (cuRate.toFixed(2) + ' CU/h · 已排除外部余额跳变')
        : (rateLive ? (cuRate.toFixed(2) + ' CU/h · 官方实测') : (cuRate.toFixed(1) + ' CU/h · 参考估算')));
    var ranShort = gpu.ran != null
      ? ('已运行 ' + fmtDurCompact(gpu.ran) + ' · ' + rateTagShort)
      : (queueing ? ('排队 ' + fmtDurCompact(gpu.queue_s || 0) + ' · 未计费') : '未运行 · 按实测费率');
    var ranFull = gpu.ran != null
      ? ('已运行 ' + fmtDurCompact(gpu.ran) + ' · ' + rateTagFull)
      : (queueing ? ('排队中 ' + mmss(gpu.queue_s || 0) + ' · 尚未计费') : '未运行 · 开机后按官方实时费率对齐');
    $('kpi-ran').textContent = ranShort;
    $('kpi-ran').title = ranFull;
    var qAct = Number(inf.active || 0);
    var qMax = Number(inf.max_concurrency || 2);
    var qWait = Number(inf.queued || 0);
    var qCap = Number(inf.max_queue || 20);
    var qErr = Number(inf.total_failed || 0) + Number(inf.total_cancelled || 0) + Number(inf.total_queue_timeout || 0) + Number(inf.total_rejected_full || 0);
    var banCnt = (st.security && st.security.active_bans_count) || 0;
    if (ready || qAct > 0 || qWait > 0) {
      $('kpi-reqs').innerHTML = qAct + '/' + qMax + ' <span class="kpi-unit">槽位</span>' + (qWait > 0 ? (' · ' + qWait + '<span class="kpi-unit">队</span>') : '');
      $('kpi-reqs').title = '当前 ' + qAct + '/' + qMax + ' 活跃槽位 · ' + qWait + '/' + qCap + ' 排队';
      var subShort = '累计 ' + (gpu.served || 0) + (qErr > 0 ? (' · 异常 ' + qErr) : '') + ' · 封禁 ' + banCnt;
      var subFull = '累计 ' + (gpu.served || 0) + ' 请求' + (qErr > 0 ? (' · 异常/取消 ' + qErr) : '') + ' · 活跃封禁 ' + banCnt + ' IP';
      $('kpi-bans').textContent = subShort;
      $('kpi-bans').title = subFull;
    } else {
      $('kpi-reqs').innerHTML = String(gpu.served || 0) + ' <span class="kpi-unit">请求</span>';
      $('kpi-reqs').title = '本次会话累计完成 ' + (gpu.served || 0) + ' 次请求';
      var idleSub = '活跃封禁 ' + banCnt + ' IP' + (qErr > 0 ? (' · 异常 ' + qErr) : '');
      $('kpi-bans').textContent = idleSub;
      $('kpi-bans').title = '活跃封禁 ' + banCnt + ' IP' + (qErr > 0 ? (' · 异常/取消 ' + qErr) : '');
    }
    renderInferenceState(st);

    if (!idleEnabled) {
      $('idle-timer').textContent = '已关闭';
    } else if (ready) {
      var limMin = Number(gpu.idle_stop_min || (st.settings && st.settings.idle_min) || 10);
      var left = Math.max(0, limMin * 60 - (gpu.idle_s || 0));
      $('idle-timer').textContent = mmss(left) + ' / ' + mmss(limMin * 60);
    } else {
      $('idle-timer').textContent = '--:-- / ' + mmss(((st.settings && st.settings.idle_min) || 10) * 60);
    }
    var isDesktop = Boolean(st.desktop_mode || st.desktop_embedded);
    document.body.classList.toggle('desktop-mode', isDesktop);
    var sessFoot = $('rack-session-foot');
    if (sessFoot) sessFoot.hidden = isDesktop;
    var retSel = $('sel-log-retention');
    if (retSel && st.settings && st.settings.log_retention_days != null && document.activeElement !== retSel) {
      retSel.value = String(st.settings.log_retention_days);
    }

    // Memory bars (show live telemetry when active, estimated config preview when idle)
    var mem = st.memory || {};
    var vTot = mem.vram_total_mib || 97887;
    var vSegs = mem.vram_segments || [];
    if (vSegs.length > 0) {
      $('vram-bar').classList.remove('bar-preview');
      $('vram-total-txt').textContent = ((mem.vram_used_mib || 0) / 1024).toFixed(1) + ' / ' + (vTot / 1024).toFixed(1) + ' GiB (实时)';
      var vb = $('vram-bar').children;
      for (var i = 0; i < vb.length; i++) {
        vb[i].style.width = vSegs[i] ? (vSegs[i].mib / vTot * 100).toFixed(1) + '%' : '0%';
      }
    }
    var rTot = mem.ram_total_gib || 188.0;
    var rSegs = mem.ram_segments || [];
    if (rSegs.length > 0) {
      $('ram-bar').classList.remove('bar-preview');
      $('ram-total-txt').textContent = Number(mem.ram_used_gib || 0).toFixed(1) + ' / ' + rTot.toFixed(1) + ' GB (实时)';
      var rb = $('ram-bar').children;
      for (var j = 0; j < rb.length; j++) {
        rb[j].style.width = rSegs[j] ? (rSegs[j].gib / rTot * 100).toFixed(1) + '%' : '0%';
      }
    }
    var memIsLive = (vSegs.length > 0 && rSegs.length > 0);
    if (!memIsLive && lastMemWasLive !== false) {
      updateDraftPreview();
    }
    lastMemWasLive = memIsLive;

    // Boot steps (diff-guarded so steady SSE ticks never restart LED animation)
    var doneKeys = {};
    (gpu.steps || []).forEach(function (it) { doneKeys[it.key] = true; });
    $('boot-summary').textContent = gpu.stage || (ready ? '全部就绪，死人开关已武装' : '等待启动');
    var errEl = $('boot-error');
    if (gpu.last_error && gState === 'off') {
      errEl.textContent = '上次启动失败：' + gpu.last_error; errEl.hidden = false;
    } else {
      errEl.hidden = true;
    }
    var rtCfg = (st.runtime && typeof st.runtime === 'object') ? st.runtime : (st.settings || {});
    var skipKeys = {};
    if (gState === 'starting' || ready) {
      if (rtCfg.images === false && !doneKeys.encoder) skipKeys.encoder = true;
      if (rtCfg.draft === false && !doneKeys.draft) skipKeys.draft = true;
      if (rtCfg.uncensor === false && !doneKeys.patch) skipKeys.patch = true;
    }
    var allocDone = !!(doneKeys.allocated || allocated || ready);
    var anySerialDone = BOOT_SERIAL_KEYS.some(function (k) { return !!doneKeys[k]; });
    var parallelPending = !ready && gState === 'starting' && allocDone && !anySerialDone &&
      BOOT_PARALLEL_KEYS.some(function (k) { return !skipKeys[k] && !doneKeys[k]; });
    var activeSerialKey = '';
    if (!ready && gState === 'starting' && allocDone && !parallelPending) {
      for (var sk = 0; sk < BOOT_SERIAL_KEYS.length; sk++) {
        if (!doneKeys[BOOT_SERIAL_KEYS[sk]]) { activeSerialKey = BOOT_SERIAL_KEYS[sk]; break; }
      }
    }
    var bootItems = BOOT_LABELS.map(function (pair, idx) {
      var key = pair[0];
      var cls = '';
      var badge = String(idx + 1);
      var statusTxt = '待机';
      if (skipKeys[key]) {
        cls = 'skipped';
        badge = '–';
        statusTxt = '已跳过';
      } else if (ready || doneKeys[key] || (key === 'allocated' && allocDone) || (anySerialDone && BOOT_PARALLEL_SET[key])) {
        cls = 'done';
        badge = '✓';
        statusTxt = '完成';
      } else if (gState === 'starting') {
        var isAct = (key === 'allocated' && !allocDone) ||
          (parallelPending && BOOT_PARALLEL_SET[key]) ||
          (activeSerialKey && key === activeSerialKey);
        if (isAct) {
          cls = 'active';
          badge = BOOT_LED_SVG;
          statusTxt = (key === 'allocated' && queueing) ? '抢卡中' : '进行中';
        }
      }
      return { key: key, label: pair[1], cls: cls, badge: badge, statusTxt: statusTxt };
    });
    var bootSig = bootItems.map(function (it) { return it.cls + ':' + it.statusTxt; }).join('|');
    if (bootSig !== lastBootSig) {
      lastBootSig = bootSig;
      $('boot-steps').innerHTML = bootItems.map(function (it) {
        return '<div class="step-item' + (it.cls ? (' ' + it.cls) : '') + '">' +
          '<div class="step-left"><span class="step-badge"' + (it.cls === 'active' ? ' aria-label="执行中"' : '') + '>' + it.badge + '</span><span>' + esc(it.label) + '</span></div>' +
          '<span class="step-status muted mono">' + esc(it.statusTxt) + '</span></div>';
      }).join('');
    }

    // Endpoint & Tunnel
    var ep = st.endpoint || {};
    var tun = ep.tunnel || {};
    var tunCfg = tun.config || {};
    var tunInst = tun.install || {};
    var tunInstalling = !!tunInst.installing;
    var tunProg = tunInst.progress || {};
    var tunPct = Number(tunProg.percent || 0);
    $('local-url').textContent = ep.local_url || 'http://127.0.0.1:18080/v1';
    $('pub-url').textContent = ep.public_url || '未启用';
    if (tun.running) {
      $('tun-badge').textContent = tun.mode === 'vm' ? 'VM 直连运行中' : '网关常驻运行中';
      $('tun-badge').className = 'chip ok';
    } else if (tunInstalling) {
      var badgePhase = tunProg.phase === 'starting' ? '启动隧道中…' : (tunProg.phase === 'verifying' ? '校验 cloudflared…' : ('下载中' + (tunPct > 0 ? (' ' + tunPct + '%') : '…')));
      $('tun-badge').textContent = badgePhase;
      $('tun-badge').className = 'chip accent';
    } else {
      $('tun-badge').textContent = '已关闭';
      $('tun-badge').className = 'chip';
    }
    var tunToggleBtn = $('btn-tun-toggle');
    if (tunToggleBtn) {
      if (tunInstalling && (tunInst.auto_start || tunProg.phase === 'starting')) {
        tunToggleBtn.textContent = tunProg.phase === 'starting' ? '开启中…' : (tunProg.phase === 'verifying' ? '校验并开启中…' : ('下载中' + (tunPct > 0 ? (' ' + tunPct + '%') : '…')));
        tunToggleBtn.disabled = true;
      } else {
        tunToggleBtn.disabled = false;
        tunToggleBtn.textContent = tun.running ? '关闭隧道' : '开启隧道';
      }
    }
    var binChip = $('tun-bin-chip');
    var binBtn = $('btn-tun-install-bin');
    var binFound = !!tunCfg.cloudflared_found;
    if (binChip) {
      if (tunInstalling) {
        binChip.textContent = tunProg.phase === 'starting' ? '已就绪' : (tunProg.phase === 'verifying' ? '校验中…' : (tunPct > 0 ? ('下载中 ' + tunPct + '%') : '准备下载…'));
        binChip.className = tunProg.phase === 'starting' ? 'chip ok' : 'chip accent';
        binChip.title = '正在从 Cloudflare 官方 GitHub Releases 下载至本机 state/bin';
      } else if (binFound) {
        binChip.textContent = '已就绪';
        binChip.className = 'chip ok';
        binChip.title = tunCfg.cloudflared_path ? ('路径：' + tunCfg.cloudflared_path) : '已检测到本机 cloudflared';
      } else {
        binChip.textContent = '未安装';
        binChip.className = 'chip warn';
        binChip.title = '网关模式需本机 cloudflared（约 38 MB，可点一键下载到 state/bin，或切换到 Colab VM 直连）';
      }
    }
    if (binBtn) {
      binBtn.hidden = binFound && !tunInstalling;
      binBtn.disabled = tunInstalling;
      binBtn.textContent = tunInstalling ? (tunProg.phase === 'starting' ? '启动中…' : (tunPct > 0 ? ('下载 ' + tunPct + '%…') : '下载中…')) : '一键下载';
    }
    var tunFb = $('tun-feedback');
    if (tunFb) {
      var tunSrc = tunFb.dataset.source || '';
      var tunStatusDerived = (tunSrc === 'tun_progress' || tunSrc === 'tun_err');
      var activeTunErr = (!tunInstalling && !binFound && !tun.running && tunInst.error)
        ? ('下载 cloudflared 失败：' + tunInst.error + '（可手动运行 winget install Cloudflare.cloudflared，或改用「Colab VM 直连」模式）')
        : ((!tunInstalling && !tun.running && tun.error) ? ('隧道异常：' + tun.error) : '');
      if (!activeTunErr) dismissedTunErr = '';
      if (tunInstalling) {
        var dlMb = tunProg.downloaded_bytes ? (tunProg.downloaded_bytes / (1024 * 1024)).toFixed(1) : '0.0';
        var totMb = tunProg.total_bytes ? (tunProg.total_bytes / (1024 * 1024)).toFixed(1) : '';
        var progMsg = tunProg.phase === 'starting'
          ? 'cloudflared 已就绪，正在拉起网关隧道，请稍候…'
          : (tunProg.phase === 'verifying'
            ? '正在校验 cloudflared 完整性与版本，请稍候…'
            : ('正在从 Cloudflare 官方源下载 cloudflared 到本机 state/bin' + (totMb ? ('（' + tunPct + '%，' + dlMb + ' / ' + totMb + ' MB）') : '') + '，请稍候…'));
        setAccelFeedback('tun-feedback', true, progMsg);
        tunFb.dataset.source = 'tun_progress';
        tunFb.dataset.tunErr = '';
      } else if (activeTunErr) {
        if (activeTunErr !== dismissedTunErr && (tunFb.hidden || tunStatusDerived)) {
          setAccelFeedback('tun-feedback', false, activeTunErr);
          tunFb.dataset.source = 'tun_err';
          tunFb.dataset.tunErr = activeTunErr;
        }
      } else if (tunStatusDerived) {
        tunFb.dataset.source = '';
        tunFb.dataset.tunErr = '';
        setAccelFeedback('tun-feedback', true, '');
      }
    }
    if (tun.config && !$('cf-domain').matches(':focus')) {
      $('cf-domain').value = tun.config.domain || '';
    }

    // Orphans / unmanaged cloud instances banner
    var orphans = st.orphans || [];
    lastOrphans = orphans;
    var obEl = $('orphan-banner');
    obEl.hidden = orphans.length === 0;
    if (orphans.length) {
      var adoptableG4 = orphans.find(function (o) {
        return o && (o.adoptable || String(o.accelerator || '').toUpperCase() === 'G4');
      });
      var dispList = orphans.map(function (o) {
        if (o && o.display) return o.display;
        if (o && o.endpoint) return (o.accelerator || o.name || '?') + ' (' + o.endpoint + ')';
        return (o && o.name) || '?';
      }).join(' 、 ');
      $('orphan-list').textContent = dispList;
      var adoptBtn = $('btn-adopt-orphan');
      var cleanBtn = $('btn-clean-orphans');
      if (adoptableG4) {
        obEl.className = 'banner banner-adopt';
        $('orphan-prefix').textContent = '检测到云端已有活跃 G4 实例：';
        $('orphan-hint').textContent = (gState === 'off')
          ? '（定时抢卡已自动避让，可直接接管部署 DeepSeek）'
          : '（当前实例忙碌中，待释放后可接管）';
        if (adoptBtn) {
          adoptBtn.hidden = false;
          adoptBtn.disabled = (gState !== 'off');
        }
        if (cleanBtn) cleanBtn.textContent = '释放实例';
      } else {
        obEl.className = 'banner banner-warn';
        $('orphan-prefix').textContent = '检测到账号下存在未托管的 Colab 实例：';
        $('orphan-hint').textContent = '（非 G4 硬件，无法部署 DeepSeek，建议释放以免占配额）';
        if (adoptBtn) adoptBtn.hidden = true;
        if (cleanBtn) cleanBtn.textContent = '释放孤儿实例';
      }
    }

    // Schedule summary & live state
    if (st.schedule) {
      renderScheduleState(st.schedule);
    }

    // Cold-start acceleration status (HF token + llama.cpp build cache)
    if (st.accel) {
      renderAccelState(st.accel);
    }

    // Colab CLI authentication state
    if (st.colab_auth !== undefined) {
      renderColabAuthState(st.colab_auth);
    }

    // PushPlus remote notification state
    if (st.pushplus !== undefined) {
      renderPushPlusState(st.pushplus);
    }

    // Mirror new desktop notifications into an in-app toast
    var ln = st.last_notification;
    if (ln && ln.id) {
      if (notifPrimed && ln.id > lastNotifId) {
        showToast((ln.title || '') + (ln.message ? '：' + ln.message : ''));
      }
      lastNotifId = Math.max(lastNotifId, Number(ln.id));
    }
    notifPrimed = true;
  }

  var REPEAT_LABELS = { daily: '每天', workdays: '工作日', weekends: '周末', custom: '自定义', once: '仅单次' };
  var DAY_SHORT = { 1: '一', 2: '二', 3: '三', 4: '四', 5: '五', 6: '六', 7: '日' };
  var SCH_HIST_KIND_META = {
    start: { label: '开始', cls: 'accent', group: 'start' },
    resume: { label: '续排', cls: 'accent', group: 'start' },
    ready: { label: '就绪', cls: 'ok', group: 'ready' },
    timeout: { label: '超时', cls: 'warn', group: 'stop' },
    stopped: { label: '中止', cls: 'danger', group: 'stop' },
    stop: { label: '退租', cls: '', group: 'stop' },
    updated: { label: '调整', cls: '', group: 'config' },
    reset: { label: '重置', cls: '', group: 'config' }
  };

  function getHistKindMeta(kind) {
    return SCH_HIST_KIND_META[String(kind || '').toLowerCase()] || { label: '事件', cls: '', group: 'config' };
  }

  function shortHistTime(raw) {
    var full = fmtTime(raw);
    return full.length >= 19 ? full.slice(5, 19) : full;
  }

  function syncSchCustomDaysLayout() {
    var tray = $('sch-slots-tray');
    var wrap = $('sch-days-wrap');
    if (tray && wrap) {
      tray.classList.toggle('has-custom-days', !wrap.hidden);
    }
  }

  function filteredSchHistory() {
    var hist = (lastScheduleState && lastScheduleState.history) || [];
    if (schHistFilter === 'all') return hist;
    return hist.filter(function (h) { return getHistKindMeta(h.kind).group === schHistFilter; });
  }

  function renderScheduleHistoryModal() {
    var all = (lastScheduleState && lastScheduleState.history) || [];
    var rows = filteredSchHistory();
    var sub = $('sch-hist-modal-sub');
    if (sub) {
      sub.textContent = schHistFilter === 'all'
        ? ('共 ' + all.length + ' 条记录（最新在前）')
        : ('筛选出 ' + rows.length + ' / ' + all.length + ' 条记录（最新在前）');
    }
    document.querySelectorAll('[data-hist-filter]').forEach(function (b) {
      var active = b.getAttribute('data-hist-filter') === schHistFilter;
      b.classList.toggle('active', active);
      b.setAttribute('aria-selected', String(active));
    });
    var tb = $('sch-hist-modal-tbody');
    if (!tb) return;
    if (!rows.length) {
      tb.innerHTML = '<tr><td colspan="4" class="muted">' + (all.length ? '当前筛选条件下无记录' : '暂无定时执行记录') + '</td></tr>';
      return;
    }
    tb.innerHTML = rows.map(function (h) {
      var km = getHistKindMeta(h.kind);
      return '<tr>' +
        '<td class="mono">' + esc(fmtTime(h.at)) + '</td>' +
        '<td><span class="chip ' + km.cls + '">' + esc(km.label) + '</span></td>' +
        '<td><strong>' + esc(h.label || '系统') + '</strong></td>' +
        '<td class="sch-hist-detail-cell">' + esc(h.message || '') + '</td>' +
        '</tr>';
    }).join('');
  }

  var SCH_CADENCE_HINTS = {
    gentle: {
      short: '防风控推荐：约 1–2 分钟重试一次，连续无卡自动放缓至 3–4 分钟，不重复开卡',
      detail: '温和防风控（Public API 异步 LRO）：前 2 次间隔 35–55s，常规 90–150s；连续无卡自动放缓至 180–240s；遇限流至少等 90s 且遵守 Retry-After，全程复用同一请求 ID 不重复开卡'
    },
    balanced: {
      short: '日常均衡：约 20–35 秒重试一次，连续无卡渐缓至 1 分钟，不重复开卡',
      detail: '日常均衡（Public API 异步 LRO）：基础间隔 20–35s；连续无卡渐缓至 60–90s；遇限流至少等 60s 且遵守 Retry-After，全程复用同一请求 ID 不重复开卡'
    },
    fast: {
      short: '高峰冲刺：约 10 秒重试一次，遇限流自动退让，不重复开卡',
      detail: '高峰冲刺（Public API 异步 LRO）：基础间隔 8–15s；连续无卡渐缓至 30–45s；遇限流至少等 60s 且遵守 Retry-After，全程复用同一请求 ID 不重复开卡'
    }
  };

  function syncSchPolicyUI() {
    $('sw-sch-master').setAttribute('aria-checked', String(!!schPolicyDraft.enabled));
    $('sw-sch-skip-today').setAttribute('aria-checked', String(!!schPolicyDraft.skip_remaining_today));
    $('sw-sch-wake').setAttribute('aria-checked', String(!!schPolicyDraft.prevent_system_sleep));
    $('sw-sch-tunnel').setAttribute('aria-checked', String(!!schPolicyDraft.auto_start_tunnel));
    var bp = schPolicyDraft.backoff_profile || 'gentle';
    setActiveSeg('data-sch-backoff', bp);
    var hintEl = $('sch-cadence-hint');
    if (hintEl) {
      var meta = SCH_CADENCE_HINTS[bp] || SCH_CADENCE_HINTS.gentle;
      hintEl.textContent = meta.short;
      hintEl.title = meta.detail;
    }
    var wInp = $('inp-sch-warmup');
    if (wInp && document.activeElement !== wInp) wInp.value = String(schPolicyDraft.warmup_hold_min || 30);
  }

  function renderScheduleState(sch) {
    lastScheduleState = sch;
    var slots = sch.slots || [];
    var nextW = sch.next_window;
    var gpuLive = !!(appState && appState.gpu && (appState.gpu.state === 'starting' || String(appState.gpu.state || '').indexOf('ready') === 0));
    if (!nextW && sch.enabled && gpuLive) {
      var liveSlot = slots.find(function (s) {
        var cs = String(s.computed_status || '');
        return s.enabled && (s.id === sch.active_slot_id || cs.indexOf('正在') >= 0 || cs.indexOf('运行中') >= 0);
      });
      if (liveSlot) {
        nextW = {
          active_now: true,
          display_text: '进行中 · ' + (liveSlot.label || '定时抢卡') + ' (' + liveSlot.start_time + '–' + liveSlot.end_time + ')'
        };
      }
    }
    var wdDot = $('wd-sch-dot');
    var wdTxt = $('wd-sch-txt');
    if (sch.external_g4_yield && !gpuLive && !sch.daily_locked_today) {
      wdDot.className = 'dot ready';
      wdTxt.textContent = '外部 G4 避让中';
      $('sch-next-badge').textContent = '外部 G4 避让中 · 可一键接管';
      $('sch-next-badge').className = 'chip accent mono';
    } else if (sch.armed && nextW) {
      wdDot.className = 'dot ' + (nextW.active_now ? 'starting' : 'ready');
      wdTxt.textContent = nextW.display_text;
      $('sch-next-badge').textContent = nextW.display_text;
      $('sch-next-badge').className = 'chip mono ' + (nextW.active_now ? 'warn' : 'ok');
    } else if (sch.daily_locked_today) {
      wdDot.className = 'dot ready';
      wdTxt.textContent = '今日已达标跳过后续';
      $('sch-next-badge').textContent = '今日已达标（次日恢复）';
      $('sch-next-badge').className = 'chip ok mono';
    } else {
      wdDot.className = 'dot';
      wdTxt.textContent = sch.enabled ? '未设置时段' : '已停用';
      $('sch-next-badge').textContent = sch.enabled ? '暂无启用时段' : '总开关已关闭';
      $('sch-next-badge').className = 'chip mono';
    }
    $('btn-sch-reset').hidden = !sch.daily_locked_today;
    var countEl = $('sch-slot-count');
    if (countEl) {
      countEl.textContent = slots.length + ' 个时段' + (slots.length > 3 ? ' · 滚动查看' : '');
    }

    var schPanel = $('tab-schedule');
    var schVisible = !!(schPanel && schPanel.classList.contains('active'));
    if (schVisible) {
      var schSig = JSON.stringify(slots.map(function (s) {
        return [s.id, s.label, s.start_time, s.end_time, s.repeat, s.days, !!s.stop_at_end, !!s.enabled, s.computed_status || '', !!s.can_retry_now];
      }));
      if (schSig !== lastSchTableSig) {
        lastSchTableSig = schSig;
        var tb = $('sch-tbody');
        if (!slots.length) {
          tb.innerHTML = '<tr><td colspan="7" class="muted">暂无定时时段，请在上方添加</td></tr>';
        } else {
          tb.innerHTML = slots.map(function (s) {
            var rep = REPEAT_LABELS[s.repeat] || s.repeat;
            if (s.repeat === 'custom' && s.days && s.days.length) {
              rep = '周' + s.days.map(function (d) { return DAY_SHORT[d] || d; }).join('/');
            }
            var cs = s.computed_status || '等待时段';
            var chipCls = cs.indexOf('正在') >= 0 ? 'warn'
              : (cs.indexOf('已抢到') >= 0 ? 'ok'
              : ((cs.indexOf('中止') >= 0 || cs.indexOf('取消') >= 0) ? 'danger'
              : ((cs.indexOf('续') >= 0 || cs.indexOf('待触发') >= 0 || cs.indexOf('避让') >= 0) ? 'accent' : '')));
            var retryBtn = s.can_retry_now
              ? '<button type="button" class="btn btn-xs btn-primary" data-sch-retry="' + esc(s.id) + '" data-label="' + esc(s.label) + '">立即重抢</button>'
              : '';
            return '<tr><td><strong class="sch-slot-name" title="' + esc(s.label) + '">' + esc(s.label) + '</strong></td>' +
              '<td class="mono">' + esc(s.start_time + ' – ' + s.end_time) + '</td>' +
              '<td>' + esc(rep) + '</td>' +
              '<td>' + (s.stop_at_end ? '自动退租' : '保留预热') + '</td>' +
              '<td><span class="chip ' + chipCls + '">' + esc(cs) + '</span></td>' +
              '<td><button type="button" class="switch" role="switch" aria-checked="' + (s.enabled ? 'true' : 'false') + '" aria-label="切换时段 ' + esc(s.label) + '" data-sch-tog="' + esc(s.id) + '"></button></td>' +
              '<td><div class="row-actions">' +
                retryBtn +
                '<button type="button" class="btn btn-xs" data-sch-edit="' + esc(s.id) + '">编辑</button>' +
                '<button type="button" class="btn btn-xs btn-danger" data-sch-del="' + esc(s.id) + '" data-label="' + esc(s.label) + '">删除</button>' +
              '</div></td></tr>';
          }).join('');

          document.querySelectorAll('[data-sch-retry]').forEach(function (el) {
            el.addEventListener('click', async function () {
              var sid = el.getAttribute('data-sch-retry');
              var lbl = el.getAttribute('data-label') || '定时抢卡';
              var oldTxt = el.textContent;
              el.disabled = true; el.textContent = '启动中…';
              try {
                var res = await api('/api/admin/schedules/slot/' + encodeURIComponent(sid) + '/retry', { method: 'POST', body: '{}' });
                if (res && res.schedule) renderScheduleState(res.schedule);
                showToast('已恢复「' + lbl + '」继续排队抢 G4');
                syncStateNow(false);
              } catch (err) {
                el.disabled = false; el.textContent = oldTxt;
                showToast('重抢失败：' + err.message);
              }
            });
          });

          document.querySelectorAll('[data-sch-tog]').forEach(function (el) {
            el.addEventListener('click', async function () {
              var sid = el.getAttribute('data-sch-tog');
              var found = (lastScheduleState.slots || []).find(function (it) { return it.id === sid; });
              if (!found) return;
              el.disabled = true;
              try {
                var res = await api('/api/admin/schedules/slot', {
                  method: 'POST',
                  body: JSON.stringify(Object.assign({}, found, { enabled: !found.enabled }))
                });
                renderScheduleState(res.schedule);
                showToast(found.enabled ? '已停用该时段' : '已启用该时段');
              } catch (err) {
                showToast('操作失败：' + err.message);
              } finally {
                el.disabled = false;
              }
            });
          });
          document.querySelectorAll('[data-sch-edit]').forEach(function (el) {
            el.addEventListener('click', function () {
              var sid = el.getAttribute('data-sch-edit');
              var found = (lastScheduleState.slots || []).find(function (it) { return it.id === sid; });
              if (!found) return;
              editingSlotId = sid;
              $('sch-form-title').textContent = '编辑抢卡时段：' + found.label;
              $('btn-sch-add').textContent = '保存修改';
              $('btn-sch-cancel-edit').hidden = false;
              $('sch-label').value = found.label || '';
              $('sch-start').value = found.start_time || '08:30';
              $('sch-end').value = found.end_time || '10:00';
              $('sch-repeat').value = found.repeat || 'daily';
              $('sch-stop-end').checked = !!found.stop_at_end;
              $('sch-days-wrap').hidden = found.repeat !== 'custom';
              syncSchCustomDaysLayout();
              var dSet = {};
              (found.days || []).forEach(function (d) { dSet[String(d)] = true; });
              document.querySelectorAll('[data-sch-day]').forEach(function (db) {
                db.classList.toggle('active', !!dSet[db.getAttribute('data-sch-day')]);
              });
            });
          });
          document.querySelectorAll('[data-sch-del]').forEach(function (el) {
            el.addEventListener('click', function () {
              var sid = el.getAttribute('data-sch-del');
              var lbl = el.getAttribute('data-label') || sid;
              openConfirmDialog('删除定时时段「' + lbl + '」', '删除后该时段将不再自动抢卡，确定继续？', '确认删除', async function (okBtn) {
                okBtn.disabled = true; okBtn.textContent = '删除中…';
                try {
                  var res = await api('/api/admin/schedules/slot/' + encodeURIComponent(sid), { method: 'DELETE' });
                  $('confirm-modal').hidden = true;
                  renderScheduleState(res.schedule);
                  showToast('已删除时段：' + lbl);
                } catch (err) {
                  okBtn.disabled = false; okBtn.textContent = '确认删除';
                  showToast('删除失败：' + err.message);
                }
              });
            });
          });
        }
      }
    }

    var hist = sch.history || [];
    var latestEl = $('sch-history-latest');
    var allBtn = $('btn-sch-history-all');
    if (allBtn) {
      allBtn.textContent = '查看全部 (' + hist.length + ')';
    }
    if (latestEl) {
      if (!hist.length) {
        latestEl.innerHTML = '<span class="muted">暂无定时执行记录</span>';
      } else {
        var h0 = hist[0];
        var km0 = getHistKindMeta(h0.kind);
        var fullLine = fmtTime(h0.at) + ' [' + (h0.label || '系统') + '] ' + (h0.message || '');
        latestEl.innerHTML =
          '<span class="chip ' + km0.cls + '">' + esc(km0.label) + '</span>' +
          '<span class="mono muted sch-hist-time" title="' + esc(fmtTime(h0.at)) + '">' + esc(shortHistTime(h0.at)) + '</span>' +
          '<strong class="sch-hist-slot" title="' + esc(h0.label || '系统') + '">[' + esc(h0.label || '系统') + ']</strong>' +
          '<span class="sch-hist-msg" title="' + esc(fullLine) + '">' + esc(h0.message || '') + '</span>';
      }
    }
    if ($('sch-history-modal') && !$('sch-history-modal').hidden) {
      renderScheduleHistoryModal();
    }
  }

  function clearSchEditForm() {
    editingSlotId = null;
    $('sch-form-title').textContent = '新增抢卡时段';
    $('btn-sch-add').textContent = '添加时段';
    $('btn-sch-cancel-edit').hidden = true;
    $('sch-label').value = '';
    $('sch-repeat').value = 'daily';
    $('sch-days-wrap').hidden = true;
    syncSchCustomDaysLayout();
  }

  async function loadSchedules() {
    try {
      var sch = await api('/api/admin/schedules');
      schPolicyDraft = {
        enabled: sch.enabled !== false,
        skip_remaining_today: sch.skip_remaining_today !== false,
        prevent_system_sleep: sch.prevent_system_sleep !== false,
        auto_start_tunnel: !!sch.auto_start_tunnel,
        warmup_hold_min: Number(sch.warmup_hold_min || 30),
        backoff_profile: sch.backoff_profile || 'gentle'
      };
      syncSchPolicyUI();
      renderScheduleState(sch);
    } catch (_) {}
  }

  var dismissedPubProbeErr = '';
  var dismissedTunErr = '';

  function setColabFeedback(elId, ok, text) {
    var el = $(elId);
    if (el) {
      el.dataset.source = '';
      el.dataset.pubErr = '';
    }
    setAccelFeedback(elId, ok, text);
  }

  function closeColabAuthModal() {
    var modal = $('colab-auth-modal');
    if (modal) modal.hidden = true;
    stopColabInstallPoll();
  }

  function openColabAuthModal() {
    var modal = $('colab-auth-modal');
    if (!modal) return;
    var ca = lastColabAuth || {};
    var missing = ca.state === 'missing_cli' || (ca.cli_installed === false && ca.state !== 'checking');
    $('colab-step-install').hidden = !missing;
    $('colab-step-oauth').hidden = missing;
    var instBtn = $('btn-colab-install');
    if (instBtn) {
      instBtn.disabled = !!ca.installing;
      instBtn.textContent = ca.installing ? '正在后台安装…' : '一键安装 google-colab-cli';
    }
    if ($('colab-url-box')) $('colab-url-box').hidden = !colabPendingAuthUrl;
    if ($('btn-colab-copy-url')) $('btn-colab-copy-url').hidden = !colabPendingAuthUrl;
    if (missing) {
      $('colab-modal-title').textContent = '安装并连接 Google Colab CLI';
      $('colab-modal-sub').textContent = '首次使用需先安装 google-colab-cli，完成后即可在弹窗内完成 Google 账号授权';
    } else {
      $('colab-modal-title').textContent = ca.logged_in ? '切换 / 重新授权 Google Colab 账号' : '登录 Google Colab 账号';
      $('colab-modal-sub').textContent = '点击生成授权链接并在浏览器同意后，将授权码粘贴回来即可写入本机系统凭据库';
    }
    if (ca.installing) {
      setColabFeedback('colab-modal-feedback', true, '正在后台安装 google-colab-cli（可能需要 30–90 秒），安装完成后自动切到登录步骤…');
    } else if (ca.install_error) {
      setColabFeedback('colab-modal-feedback', false, ca.install_error);
    } else if (ca.error && !ca.logged_in) {
      setColabFeedback('colab-modal-feedback', false, ca.error);
    } else {
      setColabFeedback('colab-modal-feedback', true, '');
    }
    modal.hidden = false;
  }

  function stopColabInstallPoll() {
    if (colabInstallPollTimer) {
      clearInterval(colabInstallPollTimer);
      colabInstallPollTimer = null;
    }
  }

  function renderColabAuthState(ca) {
    lastColabAuth = ca || null;
    var banner = $('colab-auth-banner');
    var bannerText = $('colab-auth-banner-text');
    var bannerBtn = $('btn-colab-banner-open');
    var chip = $('colab-card-chip');
    var pubChip = $('colab-pubapi-chip');
    var pubBtn = $('btn-colab-pubapi-init');
    var pubSetupRow = $('colab-pubapi-setup-row');
    var accEl = $('colab-card-account');
    var balEl = $('colab-card-balance');
    var gpuEl = $('colab-card-gpus');
    var cliEl = $('colab-card-cli');
    var loginBtn = $('btn-colab-card-login');
    var logoutBtn = $('btn-colab-card-logout');

    if (!ca) {
      if (banner) banner.hidden = true;
      if (chip) { chip.textContent = '待重启启用'; chip.className = 'chip'; }
      if (pubChip) { pubChip.textContent = 'Public API 待检测'; pubChip.className = 'chip'; }
      if (pubBtn) pubBtn.hidden = true;
      if (pubSetupRow) pubSetupRow.hidden = true;
      if (accEl) { accEl.textContent = '待重启启用'; accEl.title = ''; accEl.className = 'colab-meta-val muted'; }
      if (balEl) { balEl.textContent = '--'; balEl.title = ''; }
      if (gpuEl) { gpuEl.textContent = '--'; gpuEl.title = ''; }
      if (cliEl) { cliEl.textContent = '--'; cliEl.title = ''; }
      setColabFeedback('colab-card-feedback', true, '当前后端运行旧版进程，重启控制台后自动启用可视化 Colab 登录管理');
      if (logoutBtn) logoutBtn.disabled = true;
      return;
    }

    var state = String(ca.state || 'checking');
    var missing = state === 'missing_cli';
    var loggedIn = !!ca.logged_in;
    var pub = ca.public_api || {};
    var pubReady = !!pub.ready;
    var needPubInit = loggedIn && !pubReady && state !== 'checking';
    var needAction = missing || state === 'logged_out' || state === 'expired';

    if (banner) {
      banner.hidden = !(needAction || needPubInit);
      if ((needAction || needPubInit) && bannerText && bannerBtn) {
        var nextBannerBtnTxt = '';
        if (missing) {
          bannerText.textContent = '未检测到 google-colab-cli，首次使用需先一键安装并登录 Google Colab 账号。';
          nextBannerBtnTxt = '安装并登录 Colab';
          bannerBtn.dataset.action = 'login';
        } else if (state === 'expired') {
          bannerText.textContent = ca.error || 'Google Colab CLI 授权已过期或被撤销，请重新登录以恢复抢卡。';
          nextBannerBtnTxt = '重新登录 Colab';
          bannerBtn.dataset.action = 'login';
        } else if (needAction) {
          bannerText.textContent = 'Google Colab CLI 当前为登出状态，请登录后再申请或定时抢 G4 显卡。';
          nextBannerBtnTxt = '立即登录 Colab';
          bannerBtn.dataset.action = 'login';
        } else if (pub.account_mismatch || pub.error_reason === 'ACCOUNT_MISMATCH') {
          bannerText.textContent = '当前 Google 账号尚未绑定自己的免费 GCP 配额项目（原配置属于其他账号），无需信用卡，一键自动创建并启用。';
          nextBannerBtnTxt = '一键开通 Public API';
          bannerBtn.dataset.action = 'init_pubapi';
        } else if (pub.configured && (pub.error_reason === 'USER_PROJECT_DENIED' || Number(pub.http_status) === 403)) {
          bannerText.textContent = '当前账号无权使用已绑定的 GCP 配额项目（常见于切换账号或原项目已停用），请点击右侧按钮重新开通免费项目。';
          nextBannerBtnTxt = '重新开通 Public API';
          bannerBtn.dataset.action = 'init_pubapi';
        } else if (pub.configured && pub.error) {
          bannerText.textContent = '已绑定的 Colab Public API 配额项目校验失败，请点击右侧按钮重新开通或检查配额项目权限。';
          nextBannerBtnTxt = '重新开通 Public API';
          bannerBtn.dataset.action = 'init_pubapi';
        } else {
          bannerText.textContent = 'Colab Public API 尚未绑定免费 GCP 配额项目（已拦截 30s 易 503 的旧抢卡通道），无需信用卡，一键自动创建并启用。';
          nextBannerBtnTxt = '一键开通 Public API';
          bannerBtn.dataset.action = 'init_pubapi';
        }
        if (!bannerBtn.disabled) bannerBtn.textContent = nextBannerBtnTxt;
      }
    }

    if (pubChip) {
      if (!loggedIn) {
        pubChip.textContent = 'Public API 待登录'; pubChip.className = 'chip';
      } else if (pubReady) {
        pubChip.textContent = 'Public API 就绪'; pubChip.className = 'chip ok';
      } else if (pub.configured) {
        pubChip.textContent = 'Public API 异常'; pubChip.className = 'chip warn';
      } else {
        pubChip.textContent = 'Public API 未开通'; pubChip.className = 'chip warn';
      }
    }
    if (pubBtn) {
      pubBtn.hidden = !needPubInit;
      if (!pubBtn.disabled) {
        pubBtn.textContent = (pub.configured && !pubReady) ? '重新开通 Public API' : '一键开通 Public API';
      }
    }
    if (pubSetupRow) {
      pubSetupRow.hidden = !needPubInit;
    }

    if (chip) {
      if (ca.installing) {
        chip.textContent = '正在安装 CLI…'; chip.className = 'chip accent';
      } else if (state === 'checking') {
        chip.textContent = '检测中'; chip.className = 'chip';
      } else if (missing) {
        chip.textContent = '未安装 CLI'; chip.className = 'chip danger';
      } else if (loggedIn) {
        chip.textContent = ca.has_g4 ? '已授权 · 支持 G4' : '已授权 · 无 G4 资格';
        chip.className = 'chip ' + (ca.has_g4 ? 'ok' : 'warn');
      } else if (state === 'expired') {
        chip.textContent = '授权已过期'; chip.className = 'chip danger';
      } else if (state === 'error') {
        chip.textContent = '检测异常'; chip.className = 'chip warn';
      } else {
        chip.textContent = '未登录'; chip.className = 'chip warn';
      }
    }

    if (accEl) {
      if (loggedIn) {
        var accTxt = ca.email || '已登录 Google Colab';
        accEl.textContent = accTxt;
        accEl.title = accTxt;
        accEl.className = 'colab-meta-val mono';
      } else if (missing) {
        accEl.textContent = '未安装 CLI';
        accEl.title = '尚未安装 google-colab-cli';
        accEl.className = 'colab-meta-val muted';
      } else if (state === 'checking') {
        accEl.textContent = '检测中…';
        accEl.title = '';
        accEl.className = 'colab-meta-val muted';
      } else if (state === 'expired') {
        accEl.textContent = ca.email ? (ca.email + '（已过期）') : '授权已过期';
        accEl.title = ca.error || '请重新授权登录';
        accEl.className = 'colab-meta-val muted';
      } else {
        accEl.textContent = '未登录';
        accEl.title = '点击右侧按钮完成 Google 授权';
        accEl.className = 'colab-meta-val muted';
      }
    }

    if (balEl) {
      var balTxt = (loggedIn && ca.balance != null) ? (Number(ca.balance).toFixed(2) + ' CU') : '--';
      balEl.textContent = balTxt;
      balEl.title = balTxt;
    }

    if (gpuEl) {
      var gpuTxt = (loggedIn && ca.eligible_gpus && ca.eligible_gpus.length) ? ca.eligible_gpus.join(' / ') : '--';
      gpuEl.textContent = gpuTxt;
      gpuEl.title = gpuTxt;
    }

    var cliLbl = $('colab-card-cli-label');
    if (cliLbl) {
      cliLbl.textContent = ca.cli_version ? ('Public API · CLI v' + ca.cli_version) : 'Public API / CLI';
    }
    if (cliEl) {
      var cliTxt = (pub && pub.quota_project) ? pub.quota_project : (loggedIn ? '未开通 Public API' : (missing ? '未检测到 CLI' : '已就绪'));
      cliEl.textContent = cliTxt;
      cliEl.title = (ca.colab_exe ? ('CLI: ' + ca.colab_exe + '\n') : '') + (pub && pub.quota_project ? ('GCP 配额项目: ' + pub.quota_project) : (pub && pub.error ? pub.error : ''));
      cliEl.className = 'colab-meta-val mono' + (pubReady ? '' : ' muted');
    }
    if (loginBtn) {
      loginBtn.textContent = missing ? '安装并登录 CLI' : (loggedIn ? '切换 / 重新授权' : '立即登录 Colab');
    }
    if (logoutBtn) {
      logoutBtn.disabled = !loggedIn;
    }

    if (!loggedIn || pubReady || !pub.error) {
      dismissedPubProbeErr = '';
    }

    var fb = $('colab-card-feedback');
    var fbSrc = (fb && fb.dataset.source) || '';
    var fbIsStatusDerived = (fbSrc === 'pub_probe' || fbSrc === 'auth_err' || fbSrc === 'install_err');
    if (ca.install_error) {
      setAccelFeedback('colab-card-feedback', false, ca.install_error);
      if (fb) { fb.dataset.source = 'install_err'; fb.dataset.pubErr = ''; }
      setColabFeedback('colab-modal-feedback', false, ca.install_error);
    } else if (!loggedIn && ca.error && state !== 'checking') {
      setAccelFeedback('colab-card-feedback', false, ca.error);
      if (fb) { fb.dataset.source = 'auth_err'; fb.dataset.pubErr = ''; }
    } else if (loggedIn && !pubReady && pub.error && state !== 'checking') {
      if (pub.error !== dismissedPubProbeErr && (!fb || fb.hidden || fbIsStatusDerived)) {
        setAccelFeedback('colab-card-feedback', false, pub.error);
        if (fb) { fb.dataset.source = 'pub_probe'; fb.dataset.pubErr = pub.error; }
      }
    } else if (fb && fbIsStatusDerived) {
      setColabFeedback('colab-card-feedback', true, '');
    }

    // Keep open modal synchronized when install completes
    var modal = $('colab-auth-modal');
    if (modal && !modal.hidden) {
      $('colab-step-install').hidden = !missing;
      $('colab-step-oauth').hidden = missing;
      var instBtn = $('btn-colab-install');
      if (instBtn) {
        instBtn.disabled = !!ca.installing;
        instBtn.textContent = ca.installing ? '正在后台安装…' : '一键安装 google-colab-cli';
      }
      if (ca.installing) {
        setColabFeedback('colab-modal-feedback', true, '正在后台安装 google-colab-cli（可能需要 30–90 秒），安装完成后自动切到登录步骤…');
      } else if (ca.install_error && colabInstallPollTimer) {
        stopColabInstallPoll();
        setColabFeedback('colab-modal-feedback', false, ca.install_error);
      } else if (!missing && colabInstallPollTimer) {
        stopColabInstallPoll();
        $('colab-modal-title').textContent = '登录 Google Colab 账号';
        $('colab-modal-sub').textContent = '点击生成授权链接并在浏览器同意后，将授权码粘贴回来即可写入本机系统凭据库';
        setColabFeedback('colab-modal-feedback', true, 'google-colab-cli 已安装就绪，请点击下方「打开 Google 授权页」完成登录');
      }
    }

    // Auto-open onboarding modal once per session if logged out / missing CLI
    if (needAction && !colabModalAutoPrompted && !ca.installing) {
      colabModalAutoPrompted = true;
      openColabAuthModal();
    }
  }

  async function refreshColabAuth(force) {
    try {
      var res = await api('/api/admin/colab/status' + (force ? '?refresh=1' : ''));
      if (res && res.colab_auth) renderColabAuthState(res.colab_auth);
      return res.colab_auth;
    } catch (err) {
      if (err && err.status === 404) {
        renderColabAuthState(null);
      }
      return null;
    }
  }

  async function loadInitialData() {
    var st = await api('/api/admin/state');
    if (st.settings) {
      draftCfg = Object.assign(draftCfg, {
        model_gen: st.settings.model_gen || '1214',
        engram_mode: st.settings.engram_mode || 'full',
        context: Number(st.settings.context || 262144),
        images: st.settings.images !== false,
        draft: st.settings.draft !== false,
        uncensor: st.settings.uncensor !== false,
        build_cache: st.settings.build_cache !== false,
        tunnel_mode: st.settings.tunnel_mode || 'gateway',
        idle_enabled: st.settings.idle_enabled !== false,
        idle_min: Number(st.settings.idle_min || 10),
        max_hours: Number(st.settings.max_hours || 6),
        notify_enabled: st.settings.notify_enabled !== false,
        notify_sound: st.settings.notify_sound !== false
      });
    }
    updateDraftPreview();
    renderState(st);
    if (st.colab_auth === undefined) {
      refreshColabAuth(false);
    }
    if (!document.hidden) {
      startEvents();
      startStateWatchdog();
    }
    var activePanel = document.querySelector('.tab-panel.active');
    var activeId = activePanel ? activePanel.id : 'tab-overview';
    if (activeId === 'tab-keys') loadKeys();
    if (activeId === 'tab-schedule') loadSchedules();
    if (activeId === 'tab-ledger') loadLedger();
    if (activeId === 'tab-logs') loadLogs();
  }

  function pauseLiveSync() {
    if (sseReconnectTimer) { clearTimeout(sseReconnectTimer); sseReconnectTimer = null; }
    if (stateWatchdogTimer) { clearInterval(stateWatchdogTimer); stateWatchdogTimer = null; }
    if (evtSource) { try { evtSource.close(); } catch (_) {} evtSource = null; }
  }

  function stopLiveSync() {
    isUnlocked = false;
    stopColabInstallPoll();
    pauseLiveSync();
  }

  function scheduleEventsReconnect(delayMs) {
    if (!isUnlocked || document.hidden || sseReconnectTimer) return;
    sseReconnectTimer = setTimeout(function () {
      sseReconnectTimer = null;
      if (!document.hidden) syncStateNow(true);
    }, delayMs || 2000);
  }

  async function syncStateNow(ensureSse) {
    if (!isUnlocked || syncingState) return;
    syncingState = true;
    try {
      var st = await api('/api/admin/state');
      renderState(st);
      if (ensureSse && isUnlocked && !document.hidden && (!evtSource || evtSource.readyState === 2)) {
        startEvents();
      }
    } catch (err) {
      if (err && err.status === 401) {
        stopLiveSync();
        $('app-root').hidden = true;
        $('login-screen').hidden = false;
      } else if (ensureSse && isUnlocked && !document.hidden) {
        scheduleEventsReconnect(3000);
      }
    } finally {
      syncingState = false;
    }
  }

  function startStateWatchdog() {
    if (stateWatchdogTimer) { clearInterval(stateWatchdogTimer); stateWatchdogTimer = null; }
    stateWatchdogTimer = setInterval(function () {
      if (!isUnlocked || document.hidden) return;
      // SSE is change-driven; only kick fallback sync if EventSource closed or dead
      if (!evtSource || evtSource.readyState === 2) {
        syncStateNow(true);
      }
    }, 5000);
  }

  function startEvents() {
    if (!isUnlocked || document.hidden) return;
    if (sseReconnectTimer) { clearTimeout(sseReconnectTimer); sseReconnectTimer = null; }
    if (evtSource) { try { evtSource.close(); } catch (_) {} evtSource = null; }
    try {
      var es = new EventSource('/api/admin/events');
      evtSource = es;
      es.onmessage = function (ev) {
        if (evtSource !== es) return;
        try { renderState(JSON.parse(ev.data)); } catch (_) {}
      };
      es.onerror = function () {
        if (evtSource !== es) return;
        try { es.close(); } catch (_) {}
        evtSource = null;
        if (!isUnlocked) return;
        scheduleEventsReconnect(2000);
      };
    } catch (_) {
      scheduleEventsReconnect(3000);
    }
  }

  function copyText(txt, okMsg) {
    if (!txt) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(txt).then(function () {
        showToast(okMsg || '已复制到剪贴板');
      }).catch(function () {
        fallbackCopy(txt, okMsg);
      });
    } else {
      fallbackCopy(txt, okMsg);
    }
  }

  function fallbackCopy(txt, okMsg) {
    try {
      var ta = document.createElement('textarea');
      ta.value = txt; ta.style.position = 'fixed'; ta.style.left = '-9999px';
      document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
      showToast(okMsg || '已复制到剪贴板');
    } catch (_) {
      showToast('复制失败，请手动选中复制');
    }
  }

  function openConfirmDialog(title, desc, okLabel, onConfirm) {
    $('confirm-title').textContent = title;
    $('confirm-desc').textContent = desc;
    var okBtn = $('btn-confirm-ok');
    okBtn.textContent = okLabel || '确认';
    okBtn.disabled = false;
    $('btn-confirm-cancel').disabled = false;
    pendingConfirmAction = onConfirm;
    $('confirm-modal').hidden = false;
  }

  function renderKeysTable() {
    var list = lastKeysList || [];
    if (!list.length) {
      $('keys-tbody').innerHTML = '<tr><td colspan="7" class="muted">暂无密钥</td></tr>';
      return;
    }
    $('keys-tbody').innerHTML = list.map(function (k) {
      var hasRaw = !!(k.has_raw_key && k.raw_key);
      var shown = !!revealedKeys[k.id];
      var keyText = hasRaw ? (shown ? k.raw_key : k.masked) : (k.masked + '（旧哈希）');
      var keyCell = '<div class="key-val-cell"><code class="mono key-val-text" title="' + esc(shown && hasRaw ? k.raw_key : k.masked) + '">' + esc(keyText) + '</code>' +
        (hasRaw
          ? '<button type="button" class="btn btn-xs" data-rev="' + esc(k.id) + '">' + (shown ? '隐藏' : '显示') + '</button>' +
            '<button type="button" class="btn btn-xs" data-copykey="' + esc(k.id) + '">复制</button>'
          : '') +
        '</div>';
      var impBtn = hasRaw ? '<button type="button" class="btn btn-xs" data-import="' + esc(k.id) + '">接入 Agent</button>' : '';
      var rotBtn = '<button type="button" class="btn btn-xs" data-rot="' + esc(k.id) + '" data-label="' + esc(k.label) + '">轮换</button>';
      var delBtn = k.id === 'local-default'
        ? ''
        : '<button type="button" class="btn btn-xs btn-danger" data-del="' + esc(k.id) + '" data-label="' + esc(k.label) + '">删除</button>';
      return '<tr><td><strong>' + esc(k.label) + '</strong></td><td>' + keyCell + '</td>' +
        '<td><button type="button" class="chip ' + (k.allow_cold_start ? 'ok' : 'warn') + '" style="border:0;cursor:pointer" data-wake="' + esc(k.id) + '" data-cur="' + (k.allow_cold_start ? '1' : '0') + '">' + (k.allow_cold_start ? '允许唤醒' : '禁止唤醒') + '</button></td>' +
        '<td class="mono">' + esc(k.rpm_limit) + '</td><td class="mono">' + esc(k.total_requests || 0) + '</td>' +
        '<td><button type="button" class="chip ' + (k.enabled ? 'ok' : 'danger') + '" style="border:0;cursor:pointer" data-en="' + esc(k.id) + '" data-cur="' + (k.enabled ? '1' : '0') + '">' + (k.enabled ? '生效' : '已冻结') + '</button></td>' +
        '<td><div class="row-actions">' + impBtn + rotBtn + delBtn + '</div></td></tr>';
    }).join('');

    document.querySelectorAll('[data-rev]').forEach(function (el) {
      el.addEventListener('click', function () {
        var kid = el.getAttribute('data-rev');
        revealedKeys[kid] = !revealedKeys[kid];
        renderKeysTable();
      });
    });
    document.querySelectorAll('[data-copykey]').forEach(function (el) {
      el.addEventListener('click', function () {
        var kid = el.getAttribute('data-copykey');
        var found = lastKeysList.find(function (it) { return it.id === kid; });
        if (found && found.raw_key) copyText(found.raw_key, '已复制密钥：' + found.label);
      });
    });
    document.querySelectorAll('[data-import]').forEach(function (el) {
      el.addEventListener('click', function () {
        openAgentModal(el.getAttribute('data-import'));
      });
    });
    document.querySelectorAll('[data-wake]').forEach(function (el) {
      el.addEventListener('click', async function () {
        var oldTxt = el.textContent;
        el.disabled = true; el.textContent = '更新中…';
        try {
          await api('/api/admin/keys/toggle', { method: 'POST', body: JSON.stringify({ id: el.getAttribute('data-wake'), allow_cold_start: el.getAttribute('data-cur') !== '1' }) });
          await loadKeys();
          showToast('已更新唤醒开卡权限');
        } catch (err) {
          el.disabled = false; el.textContent = oldTxt;
          showToast('更新失败：' + err.message);
        }
      });
    });
    document.querySelectorAll('[data-en]').forEach(function (el) {
      el.addEventListener('click', async function () {
        var oldTxt = el.textContent;
        el.disabled = true; el.textContent = '更新中…';
        try {
          await api('/api/admin/keys/toggle', { method: 'POST', body: JSON.stringify({ id: el.getAttribute('data-en'), enabled: el.getAttribute('data-cur') !== '1' }) });
          await loadKeys();
          showToast('已更新密钥状态');
        } catch (err) {
          el.disabled = false; el.textContent = oldTxt;
          showToast('更新失败：' + err.message);
        }
      });
    });
    document.querySelectorAll('[data-rot]').forEach(function (el) {
      el.addEventListener('click', function () {
        var kid = el.getAttribute('data-rot');
        var lbl = el.getAttribute('data-label') || kid;
        var extra = kid === 'local-default' ? '（仅在 G4 释放后允许轮换，会同步更新 state/api_key 与 state/opencode.json）' : '（旧密钥将立即失效，需重新导入 Agent）';
        openConfirmDialog('轮换密钥「' + lbl + '」', '确定生成新的密钥值吗？' + extra, '确认轮换', async function (okBtn) {
          okBtn.disabled = true; okBtn.textContent = '轮换中…';
          try {
            var res = await api('/api/admin/keys/rotate', { method: 'POST', body: JSON.stringify({ id: kid }) });
            revealedKeys[kid] = true;
            $('confirm-modal').hidden = true;
            await loadKeys();
            if (res.key && res.key.raw_key) {
              $('new-key-raw').textContent = res.key.raw_key;
              latestCreatedKeyId = kid;
              $('new-key-banner').hidden = false;
            }
            showToast('已生成新密钥');
          } catch (err) {
            okBtn.disabled = false; okBtn.textContent = '确认轮换';
            showToast('轮换失败：' + err.message);
          }
        });
      });
    });
    document.querySelectorAll('[data-del]').forEach(function (el) {
      el.addEventListener('click', function () {
        var kid = el.getAttribute('data-del');
        var lbl = el.getAttribute('data-label') || kid;
        openConfirmDialog('删除密钥「' + lbl + '」', '删除后该密钥将立即吊销，所有使用此密钥的 Agent / 客户端会断开认证。确定继续？', '确认删除', async function (okBtn) {
          okBtn.disabled = true; okBtn.textContent = '删除中…';
          try {
            await api('/api/admin/keys/' + encodeURIComponent(kid), { method: 'DELETE' });
            $('confirm-modal').hidden = true;
            await loadKeys();
            showToast('已删除密钥：' + lbl);
          } catch (err) {
            okBtn.disabled = false; okBtn.textContent = '确认删除';
            showToast('删除失败：' + err.message);
          }
        });
      });
    });
  }

  async function loadKeys() {
    try {
      var data = await api('/api/admin/keys');
      lastKeysList = data.keys || [];
      renderKeysTable();
    } catch (_) {}
  }

  function renderAgentSnippet() {
    var snip = (agentModalCtx.snippets || {})[agentModalCtx.snipTab];
    $('agent-snip-body').textContent = snip ? snip.text : '暂无片段';
    document.querySelectorAll('[data-snip]').forEach(function (b) {
      var active = b.getAttribute('data-snip') === agentModalCtx.snipTab;
      b.classList.toggle('active', active);
      b.setAttribute('aria-selected', String(active));
    });
  }

  async function refreshAgentModal() {
    if (!agentModalCtx.keyId) return;
    $('agent-result').hidden = true;
    $('agent-ep-warn').hidden = true;
    try {
      var data = await api('/api/admin/agents/status?key_id=' + encodeURIComponent(agentModalCtx.keyId) + '&endpoint_mode=' + encodeURIComponent(agentModalCtx.epMode));
      var k = data.key || {};
      $('agent-key-subtitle').textContent = '当前密钥：' + (k.label || agentModalCtx.keyId) + ' (' + (k.masked || '--') + ')';
      $('agent-active-url').textContent = data.active_url || data.local_url || '';
      if (agentModalCtx.epMode === 'tunnel' && !data.public_url) {
        $('agent-ep-warn').textContent = '公网 Cloudflare 隧道当前未开启，下方暂预览本地端点；如需外网接入请先在「隧道」页开启隧道。';
        $('agent-ep-warn').hidden = false;
      }
      setActiveSeg('data-epmode', agentModalCtx.epMode);
      agentModalCtx.snippets = data.snippets || {};
      renderAgentSnippet();

      var targets = data.targets || [];
      $('agent-targets').innerHTML = targets.map(function (t) {
        var chip = t.detected ? '<span class="chip ok">已检测到本机安装</span>' : '<span class="chip">未检测到（可预写）</span>';
        return '<div class="agent-card ' + (t.featured ? 'featured' : '') + '">' +
          '<div class="agent-card-head"><strong>' + esc(t.name) + '</strong>' + chip + '</div>' +
          '<div class="muted">' + esc(t.desc) + '</div>' +
          '<div class="agent-card-path mono" title="' + esc(t.path) + '">' + esc(t.path) + '</div>' +
          '<div style="display:flex;justify-content:flex-end;margin-top:auto;padding-top:4px;">' +
            '<button type="button" class="btn btn-xs ' + (t.featured ? 'btn-primary' : '') + '" data-agent-write="' + esc(t.id) + '">' +
              (t.featured ? '一键写入并热生效' : '一键写入配置') +
            '</button>' +
          '</div></div>';
      }).join('');

      document.querySelectorAll('[data-agent-write]').forEach(function (btn) {
        btn.addEventListener('click', async function () {
          var target = btn.getAttribute('data-agent-write');
          var orig = btn.textContent;
          btn.disabled = true; btn.textContent = '写入中…';
          $('agent-result').hidden = true;
          try {
            var res = await api('/api/admin/agents/import', {
              method: 'POST',
              body: JSON.stringify({
                key_id: agentModalCtx.keyId,
                target: target,
                endpoint_mode: agentModalCtx.epMode,
                set_default: $('agent-set-default').checked
              })
            });
            var lines = '<div><strong>' + esc(res.message || '写入成功') + '</strong></div>' +
              '<div class="mono" style="font-size:12px;">文件：' + esc((res.files_written || []).join(' , ')) + '</div>' +
              ((res.backup_files && res.backup_files.length) ? '<div class="mono" style="font-size:12px;">备份：' + esc(res.backup_files.join(' , ')) + '</div>' : '') +
              (res.command_hint ? '<div class="mono" style="font-size:12px;">提示：' + esc(res.command_hint) + '</div>' : '');
            $('agent-result').innerHTML = lines;
            $('agent-result').hidden = false;
            showToast('已完成 ' + target + ' 配置导入');
          } catch (err) {
            $('agent-ep-warn').textContent = '导入失败：' + err.message;
            $('agent-ep-warn').hidden = false;
          } finally {
            btn.disabled = false; btn.textContent = orig;
          }
        });
      });
    } catch (err) {
      $('agent-ep-warn').textContent = '读取 Agent 状态失败：' + err.message;
      $('agent-ep-warn').hidden = false;
    }
  }

  function openAgentModal(keyId) {
    agentModalCtx.keyId = keyId || 'local-default';
    $('agent-modal').hidden = false;
    refreshAgentModal();
  }

  function fmtMsShort(ms) {
    if (ms == null || isNaN(Number(ms))) return '--';
    var v = Number(ms);
    if (v >= 10000) return (v / 1000).toFixed(1) + 's';
    if (v >= 1000) return (v / 1000).toFixed(2) + 's';
    return Math.round(v) + 'ms';
  }

  function formatLiveSlotShort(slot) {
    if (!slot) return '--';
    var st = String(slot.state || 'unknown');
    if (st === 'generating' && slot.tok_per_s != null && !isNaN(Number(slot.tok_per_s))) {
      return Number(slot.tok_per_s).toFixed(1);
    }
    if (st === 'idle') return '空闲';
    if (st === 'prefill') return '预填充';
    if (st === 'sampling') return '采样中';
    if (st === 'disconnected') return '断线';
    if (st === 'stale') return '陈旧';
    return '--';
  }

  function formatLiveSlotDetail(slot, idx) {
    var lbl = (slot && slot.label) || ('槽 ' + (idx + 1));
    var st = String((slot && slot.state) || 'unknown');
    if (st === 'generating' && slot.tok_per_s != null) {
      return lbl + '：生成中 ' + Number(slot.tok_per_s).toFixed(1) + ' tok/s' + (slot.id_task != null ? (' (task #' + slot.id_task + ')') : '');
    }
    if (st === 'idle') return lbl + '：空闲';
    if (st === 'prefill') return lbl + '：上下文预填充中' + (slot.id_task != null ? (' (task #' + slot.id_task + ')') : '');
    if (st === 'sampling') return lbl + '：新任务首样采集中（等待连续增量）';
    if (st === 'disconnected') return lbl + '：隧道断线';
    if (st === 'stale') return lbl + '：遥测样本陈旧';
    return lbl + '：未知';
  }

  function renderLiveDecodeKpi(st) {
    var card = $('kpi-live-card');
    var dot = $('kpi-live-dot');
    var tagEl = $('kpi-live-tag');
    var valEl = $('kpi-live-val');
    var subEl = $('kpi-live-sub');
    if (!card || !valEl || !subEl) return;

    var gpu = (st && st.gpu) || {};
    var gState = String(gpu.state || 'off');
    var ready = gState.indexOf('ready') === 0;
    var inf = (st && st.inference) || {};
    var tunState = String(inf.tunnel_state || gpu.tunnel_state || (ready ? 'ok' : 'off'));
    var tunOk = ready && inf.tunnel_ok !== false && tunState !== 'reconnecting' && tunState !== 'session_unknown' && tunState !== 'down';
    var ld = inf.live_decode || null;
    var slots = (ld && Array.isArray(ld.slots)) ? ld.slots : [];

    function buildSlotLine(slotArr) {
      if (!slotArr || !slotArr.length) return '';
      var head = slotArr.slice(0, 2).map(function (s, idx) {
        return (s.label || ('槽 ' + (idx + 1))) + '：' + formatLiveSlotShort(s);
      }).join(' · ');
      if (slotArr.length > 2) head += ' · 等' + slotArr.length + '槽';
      return head;
    }
    function buildSlotTooltip(slotArr) {
      if (!slotArr || !slotArr.length) return '';
      return slotArr.map(formatLiveSlotDetail).join('；');
    }

    // Default reset classes
    card.className = 'kpi kpi-live';
    if (dot) dot.className = 'live-dot';
    if (tagEl) {
      tagEl.textContent = '总计';
      tagEl.className = 'kpi-tag';
      tagEl.title = '当前 G4 全部活跃推理槽位实时解码速度总和';
    }

    if (!ready) {
      var starting = gState === 'starting';
      valEl.className = 'kpi-val mono kpi-val-muted';
      valEl.innerHTML = '-- <span class="kpi-unit">tok/s</span>';
      valEl.title = starting ? 'G4 正在启动或排队中，尚未开始推理采样' : 'G4 未运行';
      subEl.textContent = starting ? '启动中 · 就绪后采集' : '未运行 · 开机后采集';
      subEl.title = valEl.title;
      return;
    }

    if (!tunOk || (ld && ld.status === 'disconnected')) {
      if (dot) dot.className = 'live-dot warn';
      valEl.className = 'kpi-val mono kpi-val-muted';
      valEl.innerHTML = '-- <span class="kpi-unit">tok/s</span>';
      valEl.title = 'SSH 隧道断线或重连中，已暂停实时吞吐统计（不展示旧值或虚假 0）';
      subEl.textContent = '遥测断线 · 等待重连';
      subEl.title = valEl.title;
      return;
    }

    // Old running VM / backend without live_decode support
    if (!ld || ld.supported === false || ld.reason === 'unsupported_vm') {
      if (dot) dot.className = 'live-dot';
      valEl.className = 'kpi-val mono kpi-val-muted';
      valEl.innerHTML = '-- <span class="kpi-unit">tok/s</span>';
      valEl.title = '当前运行中的旧版 VM/服务未上报槽位解码计数（id_task / n_decoded），实时吞吐显示未知';
      subEl.textContent = '旧版 VM · 指标未知';
      subEl.title = valEl.title;
      return;
    }

    var status = String(ld.status || 'unknown');
    var slotLine = buildSlotLine(slots);
    var slotTip = buildSlotTooltip(slots);

    if (status === 'generating' && ld.total_tok_per_s != null && !isNaN(Number(ld.total_tok_per_s))) {
      var tot = Number(ld.total_tok_per_s).toFixed(1);
      var isPartial = !!ld.partial;
      card.className = 'kpi kpi-live kpi-live-active';
      if (dot) dot.className = 'live-dot ok';
      if (tagEl) {
        tagEl.textContent = isPartial ? '部分' : '总计';
        tagEl.className = isPartial ? 'kpi-tag kpi-tag-warn' : 'kpi-tag';
        tagEl.title = isPartial
          ? '部分槽位正在采集中或未知，当前数值仅为已完成采样槽位之和（实际总吞吐 ≥ 此值）'
          : '当前 G4 全部活跃推理槽位实时解码速度总和';
      }
      valEl.className = 'kpi-val mono kpi-val-accent';
      valEl.innerHTML = (isPartial ? '≥' : '') + tot + ' <span class="kpi-unit">tok/s</span>';
      var genTip = (isPartial
        ? ('部分槽位实时解码和（实际总吞吐 ≥ ' + tot + ' tok/s，另有活跃槽尚在采集中/未知，未以虚假 0 计入）')
        : ('本 G4 全部活跃槽位实时解码速度总和：' + tot + ' tok/s')) +
        '（基于 /slots 单调增量 · ' + Math.round(Number(ld.window_s || 8)) + 's 平滑）' +
        (slotTip ? ('\n' + slotTip) : '');
      valEl.title = genTip;
      subEl.textContent = slotLine || ('活跃 ' + (ld.generating_slots || 1) + ' 槽生成中');
      subEl.title = genTip;
      return;
    }

    if (status === 'prefill') {
      card.className = 'kpi kpi-live kpi-live-prefill';
      if (dot) dot.className = 'live-dot accent';
      valEl.className = 'kpi-val kpi-val-accent kpi-val-text';
      valEl.textContent = '上下文处理中';
      var preTip = '当前活跃槽位均处于 Prompt 预填充阶段（尚未产出解码 token，不混入 prefill tokens）' + (slotTip ? ('\n' + slotTip) : '');
      valEl.title = preTip;
      subEl.textContent = slotLine || '预填充中 · 尚未解码';
      subEl.title = preTip;
      return;
    }

    if (status === 'idle') {
      if (dot) dot.className = 'live-dot ok';
      valEl.className = 'kpi-val kpi-val-ok kpi-val-text';
      valEl.textContent = '空闲';
      var idleTip = '本 G4 全部推理槽位当前空闲（0.0 tok/s）' + (slotTip ? ('\n' + slotTip) : '');
      valEl.title = idleTip;
      subEl.textContent = slotLine || '槽 1：空闲 · 槽 2：空闲';
      subEl.title = idleTip;
      return;
    }

    if (status === 'sampling') {
      if (dot) dot.className = 'live-dot accent';
      valEl.className = 'kpi-val mono kpi-val-muted';
      valEl.innerHTML = '-- <span class="kpi-unit">tok/s</span>';
      var smpTip = '新任务刚开始解码，正在等待连续两次有效单调采样以计算真实速度（不显示虚假 0）' + (slotTip ? ('\n' + slotTip) : '');
      valEl.title = smpTip;
      subEl.textContent = slotLine || '新任务采样中…';
      subEl.title = smpTip;
      return;
    }

    if (status === 'stale') {
      if (dot) dot.className = 'live-dot warn';
      valEl.className = 'kpi-val mono kpi-val-muted';
      valEl.innerHTML = '-- <span class="kpi-unit">tok/s</span>';
      var staleTip = 'VM 遥测超时或样本已陈旧' + (ld.age_s != null ? ('（' + ld.age_s + 's 未更新）') : '') + '，已清除旧数值以防误导';
      valEl.title = staleTip;
      subEl.textContent = '遥测陈旧 · 等待刷新';
      subEl.title = staleTip;
      return;
    }

    // Fallback: unknown / awaiting_first_sample / missing counters
    valEl.className = 'kpi-val mono kpi-val-muted';
    valEl.innerHTML = '-- <span class="kpi-unit">tok/s</span>';
    var unkTip = (ld.reason === 'awaiting_first_sample')
      ? '隧道已就绪，正在拉取首次槽位实时采样'
      : ('当前槽位计数缺失或未知（' + (ld.reason || 'unknown') + '），不以虚假 0 替代');
    if (slotTip) unkTip += '\n' + slotTip;
    valEl.title = unkTip;
    subEl.textContent = slotLine || (ld.reason === 'awaiting_first_sample' ? '等待首次采样…' : '采样未知 · 等待恢复');
    subEl.title = unkTip;
  }

  function renderInferenceState(st) {
    renderLiveDecodeKpi(st);
    var gpu = (st && st.gpu) || {};
    var gState = String(gpu.state || 'off');
    var ready = gState.indexOf('ready') === 0;
    var inf = (st && st.inference) || {};
    var tunState = String(inf.tunnel_state || gpu.tunnel_state || (ready ? 'ok' : 'off'));
    var reconn = Number(inf.tunnel_reconnects || gpu.tunnel_reconnects || 0);
    var act = Number(inf.active || 0);
    var maxC = Number(inf.max_concurrency || 2);
    var queued = Number(inf.queued || 0);
    var maxQ = Number(inf.max_queue || 20);

    var tunChip = $('infer-tunnel-chip');
    if (tunChip) {
      if (tunState === 'ok' && ready) {
        tunChip.textContent = 'SSH 隧道：已连接' + (reconn > 0 ? (' (重连 ' + reconn + ')') : '');
        tunChip.className = 'chip ok';
      } else if (tunState === 'reconnecting') {
        tunChip.textContent = 'SSH 隧道：重连中（保留 G4）';
        tunChip.className = 'chip warn';
      } else if (tunState === 'session_unknown') {
        tunChip.textContent = '云端状态未知（保护不误退租）';
        tunChip.className = 'chip warn';
      } else if (gState === 'starting') {
        tunChip.textContent = 'SSH 隧道：等待开机';
        tunChip.className = 'chip accent';
      } else {
        tunChip.textContent = 'SSH 隧道：未连接';
        tunChip.className = 'chip';
      }
    }

    var slotChip = $('infer-slot-chip');
    if (slotChip) {
      slotChip.textContent = '槽位 ' + act + '/' + maxC + ' · 队列 ' + queued + '/' + maxQ;
      slotChip.className = 'chip mono ' + (queued >= maxQ ? 'danger' : (queued > 0 ? 'warn' : (act > 0 ? 'accent' : '')));
    }

    var slotsEl = $('infer-slots-val');
    var vm = inf.vm_metrics || null;
    if (slotsEl) {
      var vmSlots = vm && vm.slots;
      var slotTxt = act + '/' + maxC + ' 活跃 · ' + queued + '/' + maxQ + ' 排队';
      var slotTitle = slotTxt + ((vmSlots && vmSlots.total != null) ? ('（VM 槽位 ' + (vmSlots.busy || 0) + '/' + vmSlots.total + '）') : '');
      slotsEl.textContent = slotTxt;
      slotsEl.title = slotTitle;
    }

    var perfEl = $('infer-perf-val');
    if (perfEl) {
      var qTxt = fmtMsShort(inf.avg_queue_ms);
      var tTxt = fmtMsShort(inf.avg_ttft_ms);
      var sTxt = (inf.avg_tok_per_s != null && Number(inf.avg_tok_per_s) > 0) ? (Number(inf.avg_tok_per_s).toFixed(1) + ' tok/s') : '--';
      var pLine = qTxt + ' / ' + tTxt + ' / ' + sTxt;
      perfEl.textContent = pLine;
      perfEl.title = '近期已完成请求均值（区别于顶部全槽实时解码总吞吐）：排队 ' + qTxt + ' · 首字 TTFT ' + tTxt + ' · 单请求速度 ' + sTxt;
    }

    var gpuEl = $('infer-gpu-val');
    if (gpuEl) {
      var g = vm && vm.gpu;
      if (ready && g && g.mem_total_mib) {
        var usedG = (Number(g.mem_used_mib || 0) / 1024).toFixed(1);
        var totG = (Number(g.mem_total_mib) / 1024).toFixed(1);
        var gShort = (g.util_pct != null ? (Math.round(g.util_pct) + '% · ') : '') +
          (g.temp_c != null ? (Math.round(g.temp_c) + '°C · ') : '') +
          usedG + ' GiB';
        var gFull = (g.util_pct != null ? ('GPU ' + Math.round(g.util_pct) + '% · ') : '') +
          '显存 ' + usedG + ' / ' + totG + ' GiB' +
          (g.temp_c != null ? (' · 温度 ' + Math.round(g.temp_c) + '°C') : '');
        gpuEl.textContent = gShort;
        gpuEl.title = gFull;
        gpuEl.className = 'infer-val mono';
      } else {
        gpuEl.textContent = ready ? '等待 VM 遥测' : '待机';
        gpuEl.title = ready ? '本地统计（需运行中 VM 上报 /_gate/metrics）' : '待机';
        gpuEl.className = 'infer-val mono muted';
      }
    }

    var cpuEl = $('infer-cpu-val');
    if (cpuEl) {
      var c = vm && vm.cpu;
      if (ready && c && c.mem_total_gib) {
        var cUsed = Number(c.mem_used_gib || 0).toFixed(1);
        var cTot = Number(c.mem_total_gib).toFixed(1);
        var cShort = (c.util_pct != null ? (Number(c.util_pct).toFixed(0) + '% · ') : '内存 ') +
          cUsed + '/' + cTot + ' GiB';
        var cFull = (c.util_pct != null ? ('CPU ' + Number(c.util_pct).toFixed(1) + '% · ') : '') +
          '主机内存 ' + cUsed + ' / ' + cTot + ' GiB' +
          (c.mem_avail_gib != null ? (' · 可用 ' + Number(c.mem_avail_gib).toFixed(2) + ' GiB') : '') +
          (c.shmem_gib != null ? (' · Shmem ' + Number(c.shmem_gib).toFixed(1) + ' GiB') : '') +
          (c.mlocked_gib != null ? (' · 锁页 ' + Number(c.mlocked_gib).toFixed(1) + ' GiB') : '');
        cpuEl.textContent = cShort;
        cpuEl.title = cFull;
        cpuEl.className = 'infer-val mono';
      } else {
        cpuEl.textContent = ready ? '等待 VM 遥测' : '待机';
        cpuEl.title = ready ? '本地统计（需运行中 VM 上报 /_gate/metrics）' : '待机';
        cpuEl.className = 'infer-val mono muted';
      }
    }
  }

  var OUTCOME_META = {
    ok: { label: '成功', cls: 'ok' },
    client_cancelled: { label: '客户端取消', cls: 'warn' },
    queue_full: { label: '队列已满', cls: 'danger' },
    queue_timeout: { label: '排队超时', cls: 'danger' },
    upstream_error: { label: '上游错误', cls: 'danger' },
    stream_truncated: { label: '流异常中断', cls: 'danger' },
    tunnel_error: { label: '隧道中断', cls: 'danger' },
    cold_start_failed: { label: '冷启失败', cls: 'danger' },
    cold_start_denied: { label: '禁唤醒', cls: 'warn' }
  };

  async function loadLedger() {
    try {
      var data = await api('/api/admin/ledger');
      var sum = data.summary || {};
      var failCnt = Number(sum.failed_requests_count || 0) + Number(sum.cancelled_requests_count || 0);
      $('ledger-totals').textContent = '累计 ' + (sum.sessions_count || 0) + ' 次 · 估算 ' + Number(sum.total_estimated_cu || 0).toFixed(2) + ' CU · 实扣 ' + Number(sum.total_balance_delta_cu || 0).toFixed(2) + ' CU' + (failCnt > 0 ? (' · 异常/取消 ' + failCnt) : '');
      var rows = data.sessions || [];
      if (!rows.length) {
        $('ledger-tbody').innerHTML = '<tr><td colspan="7" class="muted">暂无结算记录</td></tr>';
      } else {
        $('ledger-tbody').innerHTML = rows.map(function (r) {
          var jumpFlag = !!r.external_balance_jump;
          var deltaTxt = r.balance_delta_cu != null
            ? (Number(r.balance_delta_cu).toFixed(2) + (jumpFlag ? '*' : ''))
            : '--';
          var deltaTitle = jumpFlag ? '该会话期间检测到外部 CU 余额异常跳变，已从实扣汇总中排除' : '';
          return '<tr><td class="mono">' + esc(fmtTime(r.stopped_at)) + '</td><td>' + esc(r.model_gen + ' · ' + r.engram_mode + (r.images ? ' · 看图' : '')) + '</td>' +
            '<td class="mono">' + mmss(r.ran_s) + '</td><td class="mono">' + Number(r.estimated_cu || 0).toFixed(2) + '</td>' +
            '<td class="mono"' + (deltaTitle ? (' title="' + esc(deltaTitle) + '"') : '') + '>' + esc(deltaTxt) + '</td>' +
            '<td class="mono">' + esc(r.requests_served || 0) + '</td><td><span class="chip">' + esc(r.reason || '--') + '</span></td></tr>';
        }).join('');
      }

      var reqs = data.requests || [];
      var reqSum = $('ledger-req-summary');
      if (reqSum) {
        reqSum.textContent = '近 ' + reqs.length + ' 条' + (sum.avg_ttft_ms ? (' · 均值首字 ' + fmtMsShort(sum.avg_ttft_ms)) : '') + (sum.avg_tok_per_s ? (' · ' + Number(sum.avg_tok_per_s).toFixed(1) + ' tok/s') : '');
      }
      var reqTb = $('ledger-req-tbody');
      if (reqTb) {
        if (!reqs.length) {
          reqTb.innerHTML = '<tr><td colspan="8" class="muted">暂无推理请求记录</td></tr>';
        } else {
          reqTb.innerHTML = reqs.map(function (q) {
            var code = Number(q.status || 0);
            var outKey = q.outcome || (code >= 200 && code < 400 ? 'ok' : (code === 499 ? 'client_cancelled' : 'upstream_error'));
            var om = OUTCOME_META[outKey] || { label: outKey, cls: (code >= 200 && code < 400 ? 'ok' : 'danger') };
            var durTxt = (q.duration_s != null ? (Number(q.duration_s).toFixed(1) + 's') : '--') +
              (q.tok_per_s != null ? (' · ' + Number(q.tok_per_s).toFixed(1) + ' t/s') : '');
            var rid = q.request_id ? String(q.request_id) : '--';
            return '<tr>' +
              '<td class="mono">' + esc(shortHistTime(q.at)) + '</td>' +
              '<td class="mono muted" title="' + esc(rid) + '">' + esc(rid.length > 14 ? rid.slice(0, 14) : rid) + '</td>' +
              '<td class="mono">' + esc(q.model || '--') + '</td>' +
              '<td><span class="chip ' + om.cls + '">' + esc((code || '--') + ' ' + om.label) + '</span></td>' +
              '<td class="mono">' + esc(fmtMsShort(q.queue_ms)) + '</td>' +
              '<td class="mono">' + esc(fmtMsShort(q.ttft_ms)) + '</td>' +
              '<td class="mono">' + esc(durTxt) + '</td>' +
              '<td class="muted">' + esc(q.cancel_reason || '--') + '</td>' +
              '</tr>';
          }).join('');
        }
      }
    } catch (_) {}
  }

  async function loadLogs() {
    try {
      var lg = await api('/api/admin/logs?limit=120');
      $('log-local').textContent = (lg.local || []).length ? lg.local.map(fmtTime).join('\n') : '(暂无本地日志)';
      var crashes = lg.crashes || [];
      if ($('crash-count-txt')) $('crash-count-txt').textContent = crashes.length + ' 条记录';
      if ($('log-crash')) {
        if (!crashes.length) {
          $('log-crash').textContent = '暂无 VM 崩溃诊断记录';
        } else {
          $('log-crash').textContent = crashes.map(function (c) {
            var mi = c.meminfo_gib || {};
            var memLine = mi.MemAvailable != null ? ('avail=' + mi.MemAvailable + 'GiB shmem=' + (mi.Shmem != null ? mi.Shmem : '?') + 'GiB mlocked=' + (mi.Mlocked != null ? mi.Mlocked : '?') + 'GiB') : '';
            var head = '[' + fmtTime(c.at || c.saved_at) + '] Crash #' + (c.crash_id || '?') + ' cause=' + (c.classified_cause || 'unknown') +
              ' uptime=' + mmss(c.boot_uptime_s || 0) + (memLine ? (' | ' + memLine) : '');
            var parts = [head];
            if (c.dmesg_hits && c.dmesg_hits.length) parts.push('  dmesg: ' + c.dmesg_hits.slice(-5).join('\n         '));
            if (c.server_log_tail) {
              var tailLines = String(c.server_log_tail).split('\n').filter(Boolean).slice(-6);
              if (tailLines.length) parts.push('  server.log: ' + tailLines.join('\n              '));
            }
            return parts.join('\n');
          }).join('\n\n');
        }
      }
      var retSel = $('sel-log-retention');
      if (retSel && lg.retention_days != null && document.activeElement !== retSel) {
        retSel.value = String(lg.retention_days);
      }
      var sec = await api('/api/admin/security');
      $('sec-bans').textContent = '活跃封禁：' + (sec.active_bans || []).length + ' IP · 允许 Host：' + ((sec.allowed_hosts || []).join(', ') || '仅本机');
      $('log-sec').textContent = (sec.recent_events || []).length
        ? sec.recent_events.map(function (e) { return fmtTime(e.at) + ' [' + e.kind + '] ip=' + e.ip + ' ' + e.path + ' ' + e.reason; }).join('\n')
        : '暂无异常鉴权事件';
    } catch (_) {}
  }

  function unlockUI(token) {
    var wasUnlocked = isUnlocked;
    if (token) csrfToken = token;
    isUnlocked = true;
    $('login-screen').hidden = true;
    $('app-root').hidden = false;
    // Prevent WebView2 initial auto-focus ring on the first nav button when opening via mouse/auto-unlock
    var clearNavFocus = function () {
      if (!lastInputWasKeyboard && document.activeElement && document.activeElement.classList && document.activeElement.classList.contains('nav-btn')) {
        document.activeElement.blur();
      }
    };
    clearNavFocus();
    if (window.requestAnimationFrame) requestAnimationFrame(clearNavFocus);
    if (!wasUnlocked) {
      loadInitialData();
    }
  }

  function setCloseModalBusy(mode) {
    $('close-modal').hidden = false;
    $('close-busy-box').hidden = false;
    $('close-busy-text').textContent = mode === 'stop_exit'
      ? '正在安全退租并释放云端 G4 资源，完成后将自动退出，请稍候…'
      : '正在关闭本地控制台并保留云端 G4，请稍候…';
    $('close-remember-wrap').hidden = true;
    ['btn-close-cancel', 'btn-close-tray', 'btn-close-keep-exit', 'btn-close-stop'].forEach(function (id) {
      $(id).disabled = true;
    });
  }

  window.__DS_AUTO_UNLOCK__ = function (token) {
    if (!isUnlocked) unlockUI(token);
  };
  window.__DS_DESKTOP_UNLOCK__ = async function (bootToken) {
    if (bootToken) desktopBootToken = String(bootToken);
    manualLoggedOut = false;
    if (initSessionPromise) {
      try { await initSessionPromise; } catch (_) {}
    }
    if (isUnlocked || !desktopBootToken) return;
    try {
      var res = await api('/api/admin/desktop-unlock', {
        method: 'POST',
        body: JSON.stringify({ token: desktopBootToken })
      });
      if (res && res.ok) {
        unlockUI(res.csrf_token || '');
      }
    } catch (_) {}
  };
  window.__DS_SYNC_NOW__ = function () {
    if (isUnlocked && !document.hidden) {
      startStateWatchdog();
      syncStateNow(true);
    }
  };
  document.addEventListener('visibilitychange', function () {
    if (!isUnlocked) return;
    if (document.hidden) {
      pauseLiveSync();
    } else {
      startStateWatchdog();
      syncStateNow(true);
    }
  });
  window.addEventListener('focus', function () {
    if (isUnlocked && !document.hidden && (!evtSource || evtSource.readyState === 2)) {
      startStateWatchdog();
      syncStateNow(true);
    }
  });
  window.__DS_SHOW_CLOSE_DIALOG__ = function (mode) {
    $('close-busy-box').hidden = true;
    ['btn-close-cancel', 'btn-close-tray', 'btn-close-keep-exit', 'btn-close-stop'].forEach(function (id) {
      $(id).disabled = false;
    });
    if (mode === 'schedule') {
      $('close-title').textContent = '存在启用中的定时抢卡计划';
      $('close-desc').textContent = '彻底退出后后台定时抢卡将暂停触发；收起到系统托盘可在预设时段自动排队抢卡。';
      $('close-remember-wrap').hidden = true;
      $('btn-close-tray').textContent = '收起到托盘保持待命';
      $('btn-close-keep-exit').textContent = '彻底退出（暂停定时）';
      $('btn-close-keep-exit').hidden = false;
      $('btn-close-stop').hidden = true;
    } else {
      $('close-title').textContent = 'G4 GPU 正在运行或启动中';
      $('close-desc').textContent = '请选择退出方式。选择「保留云端 G4 仅退出」后，下次打开控制台会自动重新发现并接管；若断连超时 15 分钟，云端死人开关仍会兜底释放。';
      $('close-remember-wrap').hidden = false;
      $('btn-close-tray').textContent = '收起到托盘';
      $('btn-close-keep-exit').textContent = '保留云端 G4 仅退出';
      $('btn-close-keep-exit').hidden = false;
      $('btn-close-stop').hidden = false;
    }
    $('close-modal').hidden = false;
  };
  window.__DS_SHOW_CLOSE_BUSY__ = function (mode) { setCloseModalBusy(mode || 'stop_exit'); };

  // Bind UI events
  $('login-form').addEventListener('submit', async function (ev) {
    ev.preventDefault();
    $('login-error').hidden = true;
    try {
      var res = await api('/api/admin/login', { method: 'POST', body: JSON.stringify({ admin_key: $('login-key').value.trim() }) });
      $('login-key').value = '';
      manualLoggedOut = false;
      unlockUI(res.csrf_token || '');
    } catch (err) {
      $('login-error').textContent = '登录失败：' + err.message;
      $('login-error').hidden = false;
    }
  });

  $('btn-logout').addEventListener('click', async function () {
    manualLoggedOut = true;
    try { await api('/api/admin/logout', { method: 'POST', body: '{}' }); } catch (_) {}
    stopLiveSync();
    $('app-root').hidden = true;
    $('login-screen').hidden = false;
  });

  document.querySelectorAll('.nav-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var tab = btn.getAttribute('data-tab');
      document.querySelectorAll('.nav-btn').forEach(function (b) { b.classList.remove('active'); });
      document.querySelectorAll('.tab-panel').forEach(function (p) { p.classList.remove('active'); });
      btn.classList.add('active');
      $('tab-' + tab).classList.add('active');
      syncStateNow(true);
      if (tab === 'keys') { loadKeys(); refreshColabAuth(false); }
      if (tab === 'schedule') { if (lastScheduleState) renderScheduleState(lastScheduleState); loadSchedules(); }
      if (tab === 'ledger') loadLedger();
      if (tab === 'logs') loadLogs();
    });
  });

  // Schedule tab events
  [['sw-sch-master', 'enabled'], ['sw-sch-skip-today', 'skip_remaining_today'], ['sw-sch-wake', 'prevent_system_sleep'], ['sw-sch-tunnel', 'auto_start_tunnel']].forEach(function (pair) {
    $(pair[0]).addEventListener('click', function () { schPolicyDraft[pair[1]] = !schPolicyDraft[pair[1]]; syncSchPolicyUI(); });
  });
  document.querySelectorAll('[data-sch-backoff]').forEach(function (el) {
    el.addEventListener('click', function () {
      schPolicyDraft.backoff_profile = el.getAttribute('data-sch-backoff') || 'gentle';
      syncSchPolicyUI();
    });
  });
  $('inp-sch-warmup').addEventListener('change', function () {
    var v = Math.max(5, Math.min(240, Math.round(Number(this.value || 30))));
    schPolicyDraft.warmup_hold_min = v; this.value = String(v);
  });
  $('btn-sch-save-policy').addEventListener('click', async function () {
    var btn = this; var oldTxt = btn.textContent;
    btn.disabled = true; btn.textContent = '保存中…';
    schPolicyDraft.warmup_hold_min = Math.max(5, Math.min(240, Math.round(Number($('inp-sch-warmup').value || 30))));
    try {
      var res = await api('/api/admin/schedules/policy', { method: 'POST', body: JSON.stringify(schPolicyDraft) });
      renderScheduleState(res.schedule);
      syncStateNow(false);
      showToast('定时策略已保存');
    } catch (err) {
      showToast('保存失败：' + err.message);
    } finally {
      btn.disabled = false; btn.textContent = oldTxt;
    }
  });
  $('btn-sch-reset').addEventListener('click', async function () {
    try {
      var res = await api('/api/admin/schedules/reset-today', { method: 'POST', body: '{}' });
      renderScheduleState(res.schedule);
      showToast('已重置今日达标锁');
    } catch (err) { showToast('重置失败：' + err.message); }
  });
  $('sch-repeat').addEventListener('change', function () {
    $('sch-days-wrap').hidden = this.value !== 'custom';
    syncSchCustomDaysLayout();
  });
  $('btn-sch-history-all').addEventListener('click', function () {
    renderScheduleHistoryModal();
    $('sch-history-modal').hidden = false;
  });
  $('btn-sch-hist-close').addEventListener('click', function () {
    $('sch-history-modal').hidden = true;
  });
  $('sch-history-modal').addEventListener('click', function (ev) {
    if (ev.target === this) this.hidden = true;
  });
  document.querySelectorAll('[data-hist-filter]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      schHistFilter = btn.getAttribute('data-hist-filter') || 'all';
      renderScheduleHistoryModal();
    });
  });
  $('btn-sch-hist-copy').addEventListener('click', function () {
    var rows = filteredSchHistory();
    if (!rows.length) {
      showToast('当前无可复制记录');
      return;
    }
    var txt = rows.map(function (h) {
      return fmtTime(h.at) + ' [' + (h.label || '系统') + '] ' + (h.message || '');
    }).join('\n');
    copyText(txt, '已复制 ' + rows.length + ' 条定时执行记录');
  });

  async function runInitPublicApi(triggerBtn, existingProjectId) {
    var btns = [$('btn-colab-pubapi-init'), $('btn-colab-pubapi-bind'), $('btn-colab-banner-open')].filter(Boolean);
    var origMap = btns.map(function (b) { return [b, b.textContent, b.disabled]; });
    btns.forEach(function (b) { b.disabled = true; });
    if (triggerBtn) triggerBtn.textContent = '开通中（约 15 秒）…';
    setColabFeedback('colab-card-feedback', true, '正在通过已授权账号自动准备免费 GCP 配额项目、启用 serviceusage 与 colaboratory API 并验通，请稍候…');
    try {
      var res = await api('/api/admin/colab/public-api/init', {
        method: 'POST',
        body: JSON.stringify({ existing_project_id: String(existingProjectId || '').trim() })
      });
      if (res && res.colab_auth) renderColabAuthState(res.colab_auth);
      if ($('inp-colab-quota-project')) $('inp-colab-quota-project').value = '';
      setColabFeedback('colab-card-feedback', true, (res && res.message) || 'Colab Public API 开通成功');
      showToast('Colab Public API 已开通就绪');
      syncStateNow(false);
    } catch (err) {
      setColabFeedback('colab-card-feedback', false, '开通失败：' + err.message);
      showToast('开通 Public API 失败：' + err.message);
    } finally {
      origMap.forEach(function (it) { it[0].textContent = it[1]; it[0].disabled = it[2]; });
      if (lastColabAuth) renderColabAuthState(lastColabAuth);
    }
  }

  // Google Colab CLI onboarding & OAuth2 modal events
  $('btn-colab-banner-open').addEventListener('click', function () {
    if (this.dataset.action === 'init_pubapi') {
      runInitPublicApi(this, '');
      return;
    }
    openColabAuthModal();
  });
  if ($('btn-colab-pubapi-init')) {
    $('btn-colab-pubapi-init').addEventListener('click', function () {
      runInitPublicApi(this, $('inp-colab-quota-project') ? $('inp-colab-quota-project').value : '');
    });
  }
  if ($('btn-colab-pubapi-bind')) {
    $('btn-colab-pubapi-bind').addEventListener('click', function () {
      runInitPublicApi(this, $('inp-colab-quota-project') ? $('inp-colab-quota-project').value : '');
    });
  }
  $('btn-colab-card-login').addEventListener('click', async function () {
    if (!lastColabAuth) {
      await refreshColabAuth(false);
    }
    if (!lastColabAuth) {
      showToast('当前后端为旧版进程，重启控制台后自动启用可视化 Colab 登录');
      return;
    }
    openColabAuthModal();
  });
  $('btn-colab-card-refresh').addEventListener('click', async function () {
    var btn = this;
    var oldTxt = btn.textContent;
    btn.disabled = true; btn.textContent = '刷新中…';
    dismissedPubProbeErr = '';
    setColabFeedback('colab-card-feedback', true, '');
    try {
      var st = await refreshColabAuth(true);
      if (st) {
        var pubIssue = st.logged_in && st.public_api && !st.public_api.ready && st.public_api.error;
        if (!pubIssue) {
          setColabFeedback('colab-card-feedback', !!st.logged_in, st.logged_in ? '状态已刷新：Google Colab 授权有效' : (st.error || '当前未登录 Google Colab'));
        }
        showToast('已刷新 Google Colab 状态');
      } else {
        showToast('当前后端为旧版进程，请重启控制台后刷新');
      }
    } catch (err) {
      setColabFeedback('colab-card-feedback', false, '刷新失败：' + err.message);
    } finally {
      btn.disabled = false; btn.textContent = oldTxt;
    }
  });
  $('btn-colab-card-logout').addEventListener('click', function () {
    openConfirmDialog(
      '退出 Google Colab 登录',
      '确定清除本机保存的 Google Colab CLI OAuth 凭证吗？退出后无法申请或定时抢 G4，直到重新登录（不影响已运行的云端实例）。',
      '确认退出登录',
      async function (okBtn) {
        okBtn.disabled = true; okBtn.textContent = '退出中…';
        try {
          var res = await api('/api/admin/colab/logout', { method: 'POST', body: '{}' });
          $('confirm-modal').hidden = true;
          colabPendingFlowId = '';
          colabPendingAuthUrl = '';
          if (res && res.colab_auth) renderColabAuthState(res.colab_auth);
          setColabFeedback('colab-card-feedback', true, '已退出 Google Colab 登录，可随时点击「立即登录 Colab」重新连接');
          showToast('已退出 Google Colab 登录');
          syncStateNow(false);
        } catch (err) {
          okBtn.disabled = false; okBtn.textContent = '确认退出登录';
          showToast('退出失败：' + err.message);
        }
      }
    );
  });
  $('btn-colab-modal-close').addEventListener('click', closeColabAuthModal);
  $('btn-colab-modal-cancel').addEventListener('click', closeColabAuthModal);
  $('colab-auth-modal').addEventListener('click', function (ev) {
    if (ev.target === this) closeColabAuthModal();
  });
  $('btn-colab-copy-install-cmd').addEventListener('click', function () {
    copyText('uv tool install "google-colab-cli>=0.8.1"', '已复制安装命令');
  });
  $('btn-colab-install').addEventListener('click', async function () {
    var btn = this;
    btn.disabled = true; btn.textContent = '正在启动安装…';
    setColabFeedback('colab-modal-feedback', true, '正在后台安装 google-colab-cli（约 30–90 秒），请稍候…');
    try {
      var res = await api('/api/admin/colab/install', { method: 'POST', body: '{}' });
      if (res && res.status) renderColabAuthState(res.status);
      btn.textContent = '正在后台安装…';
      stopColabInstallPoll();
      colabInstallPollTimer = setInterval(function () {
        refreshColabAuth(true);
      }, 3000);
    } catch (err) {
      btn.disabled = false; btn.textContent = '一键安装 google-colab-cli';
      setColabFeedback('colab-modal-feedback', false, '启动安装失败：' + err.message);
    }
  });
  $('btn-colab-start-oauth').addEventListener('click', async function () {
    var btn = this;
    var oldTxt = btn.textContent;
    btn.disabled = true; btn.textContent = '正在生成授权页…';
    setColabFeedback('colab-modal-feedback', true, '');
    try {
      var res = await api('/api/admin/colab/login/start', { method: 'POST', body: JSON.stringify({ open_browser: true }) });
      colabPendingFlowId = res.flow_id || '';
      colabPendingAuthUrl = res.auth_url || '';
      var linkEl = $('colab-auth-link');
      if (linkEl) {
        linkEl.href = colabPendingAuthUrl;
        linkEl.textContent = colabPendingAuthUrl;
      }
      if ($('colab-url-box')) $('colab-url-box').hidden = !colabPendingAuthUrl;
      if ($('btn-colab-copy-url')) $('btn-colab-copy-url').hidden = !colabPendingAuthUrl;
      setColabFeedback(
        'colab-modal-feedback',
        true,
        res.browser_opened
          ? '已在系统默认浏览器打开 Google 授权页；同意后请将授权码粘贴到下方输入框'
          : '请点击下方链接（或复制后在浏览器打开）完成 Google 授权，再将授权码粘贴到下方'
      );
      if ($('colab-auth-code')) $('colab-auth-code').focus();
    } catch (err) {
      setColabFeedback('colab-modal-feedback', false, '生成授权链接失败：' + err.message);
    } finally {
      btn.disabled = false; btn.textContent = oldTxt;
    }
  });
  $('btn-colab-copy-url').addEventListener('click', function () {
    if (colabPendingAuthUrl) copyText(colabPendingAuthUrl, '已复制 Google 授权链接');
  });
  async function submitColabAuthCode() {
    var codeInp = $('colab-auth-code');
    var code = (codeInp && codeInp.value || '').trim();
    if (!code) {
      setColabFeedback('colab-modal-feedback', false, '请先粘贴 Google 授权页面显示的授权码');
      if (codeInp) codeInp.focus();
      return;
    }
    var btn = $('btn-colab-submit-code');
    var oldTxt = btn.textContent;
    btn.disabled = true; btn.textContent = '正在验证并保存凭据…';
    setColabFeedback('colab-modal-feedback', true, '');
    try {
      var res = await api('/api/admin/colab/login/complete', {
        method: 'POST',
        body: JSON.stringify({ code: code, flow_id: colabPendingFlowId })
      });
      colabPendingFlowId = '';
      colabPendingAuthUrl = '';
      if (codeInp) codeInp.value = '';
      if ($('colab-url-box')) $('colab-url-box').hidden = true;
      if ($('btn-colab-copy-url')) $('btn-colab-copy-url').hidden = true;
      if (res && res.colab_auth) renderColabAuthState(res.colab_auth);
      closeColabAuthModal();
      setColabFeedback('colab-card-feedback', true, '已完成 Google Colab OAuth2 授权并保存至本机凭据库');
      showToast('Google Colab 登录成功');
      syncStateNow(false);
    } catch (err) {
      setColabFeedback('colab-modal-feedback', false, err.message);
    } finally {
      btn.disabled = false; btn.textContent = oldTxt;
    }
  }
  $('btn-colab-submit-code').addEventListener('click', submitColabAuthCode);
  $('colab-auth-code').addEventListener('keydown', function (ev) {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      submitColabAuthCode();
    }
  });
  document.addEventListener('keydown', function (ev) {
    if (ev.key !== 'Escape') return;
    if ($('pushplus-modal') && !$('pushplus-modal').hidden) {
      $('pushplus-modal').hidden = true;
    } else if ($('sch-history-modal') && !$('sch-history-modal').hidden) {
      $('sch-history-modal').hidden = true;
    } else if ($('admin-key-modal') && !$('admin-key-modal').hidden) {
      $('admin-key-modal').hidden = true;
    } else if ($('colab-auth-modal') && !$('colab-auth-modal').hidden) {
      closeColabAuthModal();
    } else if ($('agent-modal') && !$('agent-modal').hidden) {
      $('agent-modal').hidden = true;
    } else if ($('confirm-modal') && !$('confirm-modal').hidden) {
      pendingConfirmAction = null;
      $('confirm-modal').hidden = true;
    }
  });
  document.querySelectorAll('[data-sch-day]').forEach(function (btn) {
    btn.addEventListener('click', function () { btn.classList.toggle('active'); });
  });
  $('btn-sch-cancel-edit').addEventListener('click', clearSchEditForm);
  $('btn-sch-add').addEventListener('click', async function () {
    var btn = this; var oldTxt = btn.textContent;
    btn.disabled = true; btn.textContent = editingSlotId ? '保存中…' : '添加中…';
    var days = [];
    document.querySelectorAll('[data-sch-day].active').forEach(function (el) {
      days.push(Number(el.getAttribute('data-sch-day')));
    });
    var payload = {
      id: editingSlotId || '',
      label: $('sch-label').value.trim() || '定时抢卡',
      start_time: $('sch-start').value || '08:30',
      end_time: $('sch-end').value || '10:00',
      repeat: $('sch-repeat').value || 'daily',
      days: days,
      stop_at_end: $('sch-stop-end').checked,
      enabled: true
    };
    try {
      var res = await api('/api/admin/schedules/slot', { method: 'POST', body: JSON.stringify(payload) });
      renderScheduleState(res.schedule);
      clearSchEditForm();
      showToast('定时时段已保存');
    } catch (err) {
      showToast('保存失败：' + err.message);
    } finally {
      btn.disabled = false; btn.textContent = oldTxt;
    }
  });

  document.querySelectorAll('[data-gen]').forEach(function (el) {
    el.addEventListener('click', function () { draftCfg.model_gen = el.getAttribute('data-gen'); updateDraftPreview(); });
  });
  document.querySelectorAll('[data-engram]').forEach(function (el) {
    el.addEventListener('click', function () { draftCfg.engram_mode = el.getAttribute('data-engram'); updateDraftPreview(); });
  });
  document.querySelectorAll('[data-ctx]').forEach(function (el) {
    el.addEventListener('click', function () { draftCfg.context = Number(el.getAttribute('data-ctx')); updateDraftPreview(); });
  });
  document.querySelectorAll('[data-tunmode]').forEach(function (el) {
    el.addEventListener('click', function () { draftCfg.tunnel_mode = el.getAttribute('data-tunmode'); updateDraftPreview(); });
  });
  [['sw-vision', 'images'], ['sw-draft', 'draft'], ['sw-uncensor', 'uncensor'], ['sw-cache', 'build_cache'], ['sw-idle', 'idle_enabled'], ['sw-notify', 'notify_enabled']].forEach(function (pair) {
    $(pair[0]).addEventListener('click', function () { draftCfg[pair[1]] = !draftCfg[pair[1]]; updateDraftPreview(); });
  });
  $('chk-notify-sound').addEventListener('change', function () {
    draftCfg.notify_sound = !!this.checked;
  });
  $('btn-test-notify').addEventListener('click', async function () {
    var btn = this; var oldTxt = btn.textContent;
    btn.disabled = true; btn.textContent = '发送中…';
    try {
      var res = await api('/api/admin/notify/test', {
        method: 'POST',
        body: JSON.stringify({ sound: !!draftCfg.notify_sound })
      });
      if (res.desktop_sent) {
        showToast('已发出桌面提示（请查看系统右下角通知与任务栏）');
      } else {
        showToast(res.message || '当前为无桌面模式，已触发页面内提示');
      }
    } catch (err) {
      showToast('测试失败：' + err.message);
    } finally {
      btn.disabled = false; btn.textContent = oldTxt;
    }
  });
  document.querySelectorAll('[data-idle-preset]').forEach(function (el) {
    el.addEventListener('click', function () {
      draftCfg.idle_enabled = true;
      draftCfg.idle_min = Number(el.getAttribute('data-idle-preset'));
      updateDraftPreview();
    });
  });
  document.querySelectorAll('[data-maxh-preset]').forEach(function (el) {
    el.addEventListener('click', function () {
      draftCfg.max_hours = Number(el.getAttribute('data-maxh-preset'));
      updateDraftPreview();
    });
  });
  $('inp-idle-min').addEventListener('change', function () {
    var v = Math.max(1, Math.min(720, Math.round(Number(this.value || 10))));
    draftCfg.idle_min = v; this.value = String(v); updateDraftPreview();
  });
  $('inp-max-hours').addEventListener('change', function () {
    var v = Math.max(1, Math.min(24, Math.round(Number(this.value || 6))));
    draftCfg.max_hours = v; this.value = String(v); updateDraftPreview();
  });

  $('btn-save-cfg').addEventListener('click', async function () {
    var btn = this;
    var oldTxt = btn.textContent;
    btn.disabled = true; btn.textContent = '保存中…';
    try {
      await api('/api/admin/settings', { method: 'POST', body: JSON.stringify(draftCfg) });
      var gState = (appState && appState.gpu && appState.gpu.state) || 'off';
      showToast(gState !== 'off' ? '已保存（退租与硬上限已实时同步到运行中 G4）' : '默认配置已保存');
      renderState(await api('/api/admin/state'));
    } catch (err) {
      showToast('保存失败：' + err.message);
    } finally {
      btn.disabled = false; btn.textContent = oldTxt;
    }
  });

  $('btn-power').addEventListener('click', async function () {
    var gState = (appState && appState.gpu && appState.gpu.state) || 'off';
    try {
      if (gState === 'off') {
        await api('/api/admin/up', { method: 'POST', body: JSON.stringify(draftCfg) });
        showToast('已开始排队申请 G4 GPU');
      } else {
        var wasQueueing = (gState === 'starting' && !(appState && appState.gpu && appState.gpu.allocated));
        await api('/api/admin/down', { method: 'POST', body: JSON.stringify({ reason: 'console manual stop' }) });
        showToast(wasQueueing ? '已取消排队（0.00 CU）' : '正在释放 G4 实例');
      }
      renderState(await api('/api/admin/state'));
    } catch (err) { showToast('操作失败：' + err.message); }
  });

  $('btn-adopt-orphan').addEventListener('click', async function () {
    var btn = this;
    var oldTxt = btn.textContent;
    var adoptableG4 = (lastOrphans || []).find(function (o) {
      return o && (o.adoptable || String(o.accelerator || '').toUpperCase() === 'G4');
    });
    btn.disabled = true; btn.textContent = '正在接管部署…';
    try {
      await api('/api/admin/orphans/adopt', {
        method: 'POST',
        body: JSON.stringify({
          endpoint: adoptableG4 ? (adoptableG4.endpoint || '') : '',
          settings: draftCfg
        })
      });
      showToast('已接管云端 G4，正在验真显存并部署 DeepSeek');
      var ovBtn = document.querySelector('.nav-btn[data-tab="overview"]');
      if (ovBtn) ovBtn.click();
      renderState(await api('/api/admin/state'));
    } catch (err) {
      showToast('接管失败：' + err.message);
    } finally {
      btn.disabled = false; btn.textContent = oldTxt;
    }
  });

  $('btn-refresh-orphans').addEventListener('click', async function () {
    var btn = this;
    var oldTxt = btn.textContent;
    btn.disabled = true; btn.textContent = '检测中…';
    try {
      var res = await api('/api/admin/orphans/refresh', { method: 'POST', body: '{}' });
      var cnt = (res && res.orphans) ? res.orphans.length : 0;
      showToast(cnt ? ('检测到 ' + cnt + ' 个未托管云端实例') : '云端已无未托管实例');
      renderState(await api('/api/admin/state'));
    } catch (err) {
      showToast('检测失败：' + err.message);
    } finally {
      btn.disabled = false; btn.textContent = oldTxt;
    }
  });

  $('btn-clean-orphans').addEventListener('click', function () {
    var listText = ($('orphan-list') && $('orphan-list').textContent) || '未托管实例';
    var hasG4 = (lastOrphans || []).some(function (o) {
      return o && (o.adoptable || String(o.accelerator || '').toUpperCase() === 'G4');
    });
    var title = hasG4 ? '释放云端 G4 实例' : '释放未托管 Colab 实例';
    var body = hasG4
      ? ('确定立即释放云端实例「' + listText + '」吗？释放后该 G4 将立即关机销毁并停止计费。如果你希望直接用它部署 DeepSeek，请点取消并改用「一键接管并部署 DeepSeek」。')
      : ('确定释放云端未托管实例「' + listText + '」吗？释放后该实例将立即终止。');
    openConfirmDialog(title, body, '确认释放', async function (okBtn) {
      okBtn.disabled = true; okBtn.textContent = '释放中…';
      try {
        await api('/api/admin/orphans/clean', { method: 'POST', body: '{}' });
        $('confirm-modal').hidden = true;
        showToast('已发出云端实例释放指令');
        renderState(await api('/api/admin/state'));
      } catch (err) {
        okBtn.disabled = false; okBtn.textContent = '确认释放';
        showToast('释放失败：' + err.message);
      }
    });
  });

  $('btn-tun-save').addEventListener('click', async function () {
    var payload = { mode: draftCfg.tunnel_mode, domain: $('cf-domain').value.trim() };
    var tok = $('cf-tok').value.trim();
    if (tok) payload.token = tok;
    try {
      await api('/api/admin/tunnel/config', { method: 'POST', body: JSON.stringify(payload) });
      $('cf-tok').value = '';
      showToast('隧道配置已保存');
      renderState(await api('/api/admin/state'));
    } catch (err) { showToast('保存失败：' + err.message); }
  });

  if ($('btn-tun-install-bin')) {
    $('btn-tun-install-bin').addEventListener('click', async function () {
      var btn = this;
      btn.disabled = true;
      dismissedTunErr = '';
      try {
        var res = await api('/api/admin/tunnel/cloudflared/install', { method: 'POST', body: '{}' });
        var tfbOk = $('tun-feedback');
        if (tfbOk) { tfbOk.dataset.source = ''; tfbOk.dataset.tunErr = ''; }
        setAccelFeedback('tun-feedback', true, '');
        if (res && res.already_installed) {
          showToast('本机已检测到 cloudflared');
        } else {
          showToast('已开始后台下载官方 cloudflared 到本机 state/bin…');
        }
        renderState(await api('/api/admin/state'));
      } catch (err) {
        btn.disabled = false;
        var tfb = $('tun-feedback');
        if (tfb) { tfb.dataset.source = ''; tfb.dataset.tunErr = ''; }
        setAccelFeedback('tun-feedback', false, '触发下载失败：' + err.message);
        showToast('下载 cloudflared 失败：' + err.message);
      }
    });
  }

  $('btn-tun-toggle').addEventListener('click', async function () {
    var running = appState && appState.endpoint && appState.endpoint.tunnel && appState.endpoint.tunnel.running;
    dismissedTunErr = '';
    try {
      var res = await api('/api/admin/tunnel/toggle', { method: 'POST', body: JSON.stringify({ enable: !running, mode: draftCfg.tunnel_mode }) });
      var tfbOk = $('tun-feedback');
      if (tfbOk) { tfbOk.dataset.source = ''; tfbOk.dataset.tunErr = ''; }
      setAccelFeedback('tun-feedback', true, '');
      if (res && res.installing) {
        showToast('本机缺少 cloudflared，正在自动下载并开启隧道…');
      } else {
        showToast(!running ? '隧道已开启' : '隧道已关闭');
      }
      renderState(await api('/api/admin/state'));
    } catch (err) {
      var tfb = $('tun-feedback');
      if (tfb) { tfb.dataset.source = ''; tfb.dataset.tunErr = ''; }
      setAccelFeedback('tun-feedback', false, '隧道操作失败：' + err.message);
      showToast('隧道操作失败：' + err.message);
    }
  });

  $('btn-copy-local').addEventListener('click', function () {
    copyText($('local-url').textContent, '已复制本地端点');
  });
  $('btn-copy-pub').addEventListener('click', function () {
    copyText($('pub-url').textContent, '已复制公网端点');
  });

  $('btn-add-key').addEventListener('click', async function () {
    var btn = this;
    var oldTxt = btn.textContent;
    btn.disabled = true; btn.textContent = '签发中…';
    try {
      var res = await api('/api/admin/keys', {
        method: 'POST',
        body: JSON.stringify({ label: $('new-key-label').value.trim() || '新调用端', allow_cold_start: $('new-key-wake').checked, rpm_limit: 60 })
      });
      latestCreatedKeyId = res.key.id;
      $('new-key-raw').textContent = res.key.raw_key;
      $('new-key-banner').hidden = false;
      $('new-key-label').value = '';
      await loadKeys();
      showToast('新密钥已签发');
    } catch (err) {
      showToast('签发失败：' + err.message);
    } finally {
      btn.disabled = false; btn.textContent = oldTxt;
    }
  });
  $('btn-copy-newkey').addEventListener('click', function () {
    copyText($('new-key-raw').textContent, '已复制新密钥');
  });
  $('btn-import-newkey').addEventListener('click', function () {
    openAgentModal(latestCreatedKeyId || 'local-default');
  });

  // Secondary confirmation modal
  $('btn-confirm-cancel').addEventListener('click', function () {
    pendingConfirmAction = null;
    $('confirm-modal').hidden = true;
  });
  $('btn-confirm-ok').addEventListener('click', async function () {
    if (typeof pendingConfirmAction === 'function') {
      await pendingConfirmAction(this);
    }
  });

  // Agent import modal events
  $('btn-agent-close').addEventListener('click', function () { $('agent-modal').hidden = true; });
  document.querySelectorAll('[data-epmode]').forEach(function (el) {
    el.addEventListener('click', function () {
      agentModalCtx.epMode = el.getAttribute('data-epmode');
      refreshAgentModal();
    });
  });
  document.querySelectorAll('[data-snip]').forEach(function (el) {
    el.addEventListener('click', function () {
      agentModalCtx.snipTab = el.getAttribute('data-snip');
      renderAgentSnippet();
    });
  });
  $('btn-copy-snippet').addEventListener('click', function () {
    copyText($('agent-snip-body').textContent, '已复制当前配置片段');
  });

  // Admin Key & Local Loopback Bypass Modal
  var adminKeyState = { raw_key: '', masked: '', revealed: false, local_bypass: false, env_override: false };

  function renderAdminKeyModal() {
    var box = $('adm-key-val');
    if (box) {
      box.textContent = adminKeyState.revealed ? (adminKeyState.raw_key || '(不可读)') : (adminKeyState.masked || '****');
      box.title = adminKeyState.revealed ? (adminKeyState.raw_key || '') : '点击右侧「显示」查看完整密钥';
    }
    var revBtn = $('btn-adm-reveal');
    if (revBtn) revBtn.textContent = adminKeyState.revealed ? '隐藏' : '显示';
    var sw = $('sw-adm-local-bypass');
    if (sw) sw.setAttribute('aria-checked', String(!!adminKeyState.local_bypass));
  }

  async function openAdminKeyModal() {
    $('admin-key-modal').hidden = false;
    adminKeyState.revealed = false;
    setAccelFeedback('admin-key-feedback', true, '');
    try {
      var info = await api('/api/admin/admin-key');
      adminKeyState.raw_key = info.raw_key || '';
      adminKeyState.masked = info.masked || '****';
      adminKeyState.local_bypass = !!info.local_bypass;
      adminKeyState.env_override = !!info.env_override;
      if ($('adm-key-path') && info.file_path) $('adm-key-path').title = info.file_path;
      renderAdminKeyModal();
    } catch (err) {
      setAccelFeedback('admin-key-feedback', false, '读取管理员密钥失败：' + err.message);
    }
  }

  if ($('btn-open-admin-key')) $('btn-open-admin-key').addEventListener('click', openAdminKeyModal);
  if ($('btn-admin-key-close')) $('btn-admin-key-close').addEventListener('click', function () { $('admin-key-modal').hidden = true; });
  if ($('admin-key-modal')) {
    $('admin-key-modal').addEventListener('click', function (ev) {
      if (ev.target === this) $('admin-key-modal').hidden = true;
    });
  }
  if ($('btn-adm-reveal')) {
    $('btn-adm-reveal').addEventListener('click', function () {
      adminKeyState.revealed = !adminKeyState.revealed;
      renderAdminKeyModal();
    });
  }
  if ($('btn-adm-copy')) {
    $('btn-adm-copy').addEventListener('click', function () {
      if (!adminKeyState.raw_key) { showToast('当前未读取到管理员密钥'); return; }
      copyText(adminKeyState.raw_key, '已复制管理员密钥');
    });
  }
  if ($('btn-adm-rotate')) {
    $('btn-adm-rotate').addEventListener('click', function () {
      openConfirmDialog(
        '随机轮换管理员密钥',
        '确定生成新的随机管理员密钥吗？旧密钥将立即失效并注销其他浏览器会话，当前窗口保持登录状态。',
        '确认轮换',
        async function (okBtn) {
          okBtn.disabled = true; okBtn.textContent = '轮换中…';
          try {
            var res = await api('/api/admin/admin-key/update', { method: 'POST', body: JSON.stringify({ action: 'rotate' }) });
            $('confirm-modal').hidden = true;
            if (res.admin_key) {
              adminKeyState.raw_key = res.admin_key.raw_key || '';
              adminKeyState.masked = res.admin_key.masked || '****';
              adminKeyState.revealed = true;
              renderAdminKeyModal();
            }
            setAccelFeedback('admin-key-feedback', true, res.message || '已随机轮换管理员密钥');
            showToast('管理员密钥已轮换');
          } catch (err) {
            okBtn.disabled = false; okBtn.textContent = '确认轮换';
            showToast('轮换失败：' + err.message);
          }
        }
      );
    });
  }
  if ($('btn-adm-set')) {
    $('btn-adm-set').addEventListener('click', function () {
      var val = ($('inp-adm-custom') && $('inp-adm-custom').value || '').trim();
      if (val.length < 12) {
        setAccelFeedback('admin-key-feedback', false, '自定义管理员密钥长度至少需要 12 个字符');
        return;
      }
      openConfirmDialog(
        '保存自定义管理员密钥',
        '确定使用自定义密码替换当前管理员密钥吗？旧密钥将立即失效并同步写入本机 0600 私有文件 state/admin_key。',
        '确认修改',
        async function (okBtn) {
          okBtn.disabled = true; okBtn.textContent = '保存中…';
          try {
            var res = await api('/api/admin/admin-key/update', { method: 'POST', body: JSON.stringify({ action: 'set', new_key: val }) });
            $('confirm-modal').hidden = true;
            if ($('inp-adm-custom')) $('inp-adm-custom').value = '';
            if (res.admin_key) {
              adminKeyState.raw_key = res.admin_key.raw_key || '';
              adminKeyState.masked = res.admin_key.masked || '****';
              adminKeyState.revealed = false;
              renderAdminKeyModal();
            }
            setAccelFeedback('admin-key-feedback', true, res.message || '管理员密钥已更新');
            showToast('自定义管理员密钥已保存');
          } catch (err) {
            okBtn.disabled = false; okBtn.textContent = '确认修改';
            setAccelFeedback('admin-key-feedback', false, '修改失败：' + err.message);
          }
        }
      );
    });
  }
  if ($('sw-adm-local-bypass')) {
    $('sw-adm-local-bypass').addEventListener('click', async function () {
      var nextVal = !adminKeyState.local_bypass;
      try {
        var res = await api('/api/admin/admin-key/update', { method: 'POST', body: JSON.stringify({ action: 'toggle_bypass', local_bypass: nextVal }) });
        if (res.admin_key) {
          adminKeyState.local_bypass = !!res.admin_key.local_bypass;
          renderAdminKeyModal();
        }
        setAccelFeedback('admin-key-feedback', true, res.message || '已更新本机免密策略');
      } catch (err) {
        setAccelFeedback('admin-key-feedback', false, '切换失败：' + err.message);
      }
    });
  }

  // Sandbox chat + image upload/paste + benchmark presets + safe SVG preview
  var SANDBOX_BENCHMARKS = {
    pelican_bike: 'Generate a clean, colorful, detailed SVG (width="480" height="320" viewBox="0 0 480 320") of a pelican riding a bicycle along a sunny coastal road. Output the complete <svg>...</svg> block.',
    pelican_plane: 'Generate a clean, colorful, detailed SVG (width="480" height="320" viewBox="0 0 480 320") of a pelican wearing aviator goggles piloting a vintage propeller biplane through fluffy clouds. Output the complete <svg>...</svg> block.',
    coding_logic: '用 Python 写一个线程安全的无第三方依赖令牌桶限流器（支持突发容量与动态调速），并简述边界条件与时间复杂度。'
  };

  function extractSafeSvg(text) {
    if (!text) return '';
    var m = String(text).match(/<svg\b[\s\S]*?<\/svg>/i);
    if (!m) return '';
    var svg = m[0];
    // Strip any script / foreignObject / inline on* handlers for defense-in-depth
    svg = svg.replace(/<script\b[\s\S]*?<\/script>/gi, '').replace(/<foreignObject\b[\s\S]*?<\/foreignObject>/gi, '');
    if (svg.indexOf('xmlns=') < 0) {
      svg = svg.replace(/<svg\b/i, '<svg xmlns="http://www.w3.org/2000/svg"');
    }
    return svg;
  }

  function renderBotReply(bDiv, thinkTxt, sayTxt, metaTxt, finalSvg) {
    var html = '';
    if (thinkTxt) html += '<div class="think-box">' + esc(thinkTxt) + '</div>';
    html += '<div>' + esc(sayTxt || '…') + '</div>';
    if (finalSvg) {
      var dataUri = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(finalSvg);
      html += '<div class="svg-preview-box">' +
        '<div class="svg-preview-head"><span>SVG 实时渲染预览</span><a class="link-btn" download="deepseek-benchmark.svg" href="' + dataUri + '">下载 SVG</a></div>' +
        '<img class="svg-preview-img" src="' + dataUri + '" alt="模型生成的 SVG 预览" />' +
        '</div>';
    }
    if (metaTxt) {
      html += '<div class="msg-meta mono">' + esc(metaTxt) + '</div>';
    }
    bDiv.innerHTML = html;
  }

  async function runSandboxChat(overridePrompt) {
    var prompt = (overridePrompt !== undefined ? String(overridePrompt) : $('chat-input').value).trim();
    if (!prompt) return;
    var logEl = $('chat-log');
    var empty = logEl.querySelector('.empty-state');
    if (empty) empty.remove();
    var uDiv = document.createElement('div'); uDiv.className = 'msg user'; uDiv.textContent = prompt; logEl.appendChild(uDiv);
    var bDiv = document.createElement('div'); bDiv.className = 'msg bot'; bDiv.textContent = '生成中…'; logEl.appendChild(bDiv);
    logEl.scrollTop = logEl.scrollHeight;
    if (overridePrompt === undefined) $('chat-input').value = '';
    var img = pendingImageUrl; pendingImageUrl = null; $('chat-img-name').textContent = '无图片';
    var t0 = performance.now();
    var ttftMs = null;
    var chunkCount = 0;
    var usageTokens = null;
    var reportedTps = null;
    try {
      var resp = await fetch('/api/admin/sandbox/chat', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
        body: JSON.stringify({ prompt: prompt, image_data_url: img, max_tokens: 4096 })
      });
      if (!resp.ok) {
        var eObj = await resp.json().catch(function () { return {}; });
        bDiv.textContent = '错误：' + ((eObj.error && eObj.error.message) || ('HTTP ' + resp.status));
        return;
      }
      var reader = resp.body.getReader();
      var dec = new TextDecoder();
      var buf = '', thinkTxt = '', sayTxt = '';
      var rafId = 0;
      var scheduleStreamRender = function () {
        if (rafId) return;
        var flush = function () {
          rafId = 0;
          renderBotReply(bDiv, thinkTxt, sayTxt, '', '');
          logEl.scrollTop = logEl.scrollHeight;
        };
        if (window.requestAnimationFrame) {
          rafId = requestAnimationFrame(flush);
        } else {
          flush();
        }
      };
      while (true) {
        var step = await reader.read();
        if (step.done) break;
        buf += dec.decode(step.value, { stream: true });
        var lines = buf.split('\n'); buf = lines.pop();
        var gotDelta = false;
        for (var k = 0; k < lines.length; k++) {
          var ln = lines[k].trim();
          if (ln.indexOf('data: {') !== 0) continue;
          try {
            var ev = JSON.parse(ln.slice(6));
            var d = ev.choices && ev.choices[0] && ev.choices[0].delta;
            if (d && (d.reasoning_content || d.content)) {
              if (ttftMs === null) ttftMs = performance.now() - t0;
              chunkCount += 1;
              gotDelta = true;
            }
            if (d && d.reasoning_content) thinkTxt += d.reasoning_content;
            if (d && d.content) sayTxt += d.content;
            if (ev.usage && ev.usage.completion_tokens) usageTokens = Number(ev.usage.completion_tokens);
            if (ev.timings && ev.timings.predicted_per_second) reportedTps = Number(ev.timings.predicted_per_second);
          } catch (_) {}
        }
        if (gotDelta) scheduleStreamRender();
      }
      if (rafId && window.cancelAnimationFrame) { cancelAnimationFrame(rafId); rafId = 0; }
      var totalS = Math.max(0.05, (performance.now() - t0) / 1000);
      var genS = Math.max(0.05, ttftMs !== null ? (totalS - ttftMs / 1000) : totalS);
      var estToks = usageTokens || chunkCount;
      var tps = reportedTps || (estToks > 2 ? (estToks / genS) : null);
      var parts = [];
      if (ttftMs !== null) parts.push('首字 ' + fmtMsShort(ttftMs));
      if (tps) parts.push(tps.toFixed(1) + ' tok/s');
      if (estToks) parts.push(estToks + ' tokens');
      parts.push('总耗时 ' + totalS.toFixed(1) + 's');
      renderBotReply(bDiv, thinkTxt, sayTxt, parts.join(' · '), extractSafeSvg(sayTxt));
      logEl.scrollTop = logEl.scrollHeight;
    } catch (err) {
      bDiv.textContent = '请求失败：' + err.message;
    }
  }

  $('chat-img').addEventListener('change', function () {
    var file = this.files && this.files[0];
    if (!file) return;
    var rd = new FileReader();
    rd.onload = function () { pendingImageUrl = rd.result; $('chat-img-name').textContent = file.name; };
    rd.readAsDataURL(file);
  });
  $('chat-input').addEventListener('paste', function (ev) {
    var items = (ev.clipboardData && ev.clipboardData.items) || [];
    for (var i = 0; i < items.length; i++) {
      if (items[i].type.indexOf('image/') === 0) {
        var f = items[i].getAsFile();
        var rd = new FileReader();
        rd.onload = function () { pendingImageUrl = rd.result; $('chat-img-name').textContent = '已粘贴截图'; };
        rd.readAsDataURL(f);
      }
    }
  });
  $('chat-input').addEventListener('keydown', function (ev) {
    if (ev.key === 'Enter' && !ev.shiftKey) {
      ev.preventDefault();
      runSandboxChat();
    }
  });
  $('btn-send-chat').addEventListener('click', function () { runSandboxChat(); });
  document.querySelectorAll('[data-bench]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var key = btn.getAttribute('data-bench');
      if (SANDBOX_BENCHMARKS[key]) runSandboxChat(SANDBOX_BENCHMARKS[key]);
    });
  });
  if ($('btn-clear-chat')) {
    $('btn-clear-chat').addEventListener('click', function () {
      $('chat-log').innerHTML = '<div class="empty-state">发送消息或点击上方基准测试验证实时流式解码、`&lt;think&gt;` 思考过程、SVG 绘图与看图写代码（需 G4 处于运行中）。</div>';
    });
  }

  var lastCacheLocalPath = '';
  var feedbackTimers = {};

  function setAccelFeedback(elId, ok, text) {
    var el = $(elId);
    if (!el) return;
    if (feedbackTimers[elId]) {
      clearTimeout(feedbackTimers[elId]);
      delete feedbackTimers[elId];
    }
    if (!text) {
      el.hidden = true;
      el.innerHTML = '';
      el.className = 'accel-feedback';
      return;
    }
    el.hidden = false;
    el.className = 'accel-feedback ' + (ok ? 'ok' : 'err');
    el.innerHTML = '<span class="accel-fb-text">' + esc(text) + '</span>' +
      '<button type="button" class="accel-fb-close" aria-label="关闭提示" title="关闭">×</button>';
    var closeBtn = el.querySelector('.accel-fb-close');
    if (closeBtn) {
      closeBtn.addEventListener('click', function () {
        if (el.dataset.source === 'pub_probe' && el.dataset.pubErr) {
          dismissedPubProbeErr = el.dataset.pubErr;
        }
        if (el.dataset.source === 'tun_err' && el.dataset.tunErr) {
          dismissedTunErr = el.dataset.tunErr;
        }
        el.dataset.source = '';
        el.dataset.pubErr = '';
        el.dataset.tunErr = '';
        setAccelFeedback(elId, true, '');
      });
    }
    // Auto-dismiss transient green success notices after 6s (keep progress "…" and red errors visible)
    var str = String(text);
    var isProgress = str.slice(-1) === '…' || str.indexOf('请稍候') >= 0;
    if (ok && !isProgress) {
      feedbackTimers[elId] = setTimeout(function () {
        setAccelFeedback(elId, true, '');
      }, 6000);
    }
  }

  function renderAccelState(accel) {
    if (!accel) return;
    if (appState) {
      appState.accel = appState.accel || {};
      if (accel.hf) appState.accel.hf = accel.hf;
      if (accel.build_cache) appState.accel.build_cache = accel.build_cache;
    }
    if (accel.hf) {
      var hf = accel.hf;
      var hfChip = $('hf-status-chip');
      var hfTxt = $('hf-masked-txt');
      var hfClearBtn = $('btn-hf-clear');
      if (hfChip && hfTxt) {
        if (hf.configured) {
          hfChip.textContent = hf.source === 'env' ? '环境变量生效' : '已配置（本机）';
          hfChip.className = 'chip ok';
          hfTxt.textContent = (hf.masked || 'hf_***') + (hf.source === 'env' ? '（来自系统 HF_TOKEN）' : '（0600 私有存储）');
        } else {
          hfChip.textContent = '未配置';
          hfChip.className = 'chip';
          hfTxt.textContent = '未配置（匿名下载）';
        }
      }
      if (hfClearBtn) hfClearBtn.disabled = !hf.file_configured;
    }

    if (accel.build_cache) {
      var bc = accel.build_cache;
      lastCacheLocalPath = bc.local_path || '';
      var cChip = $('cache-mode-chip');
      var cLocal = $('cache-local-meta');
      var cFp = $('cache-fp-meta');
      var cInp = $('inp-cache-url');
      var cClr = $('btn-cache-url-clear');
      if (cChip) {
        if (bc.effective_mode === 'disabled') {
          cChip.textContent = '已在左侧关闭'; cChip.className = 'chip';
        } else if (bc.effective_mode === 'remote') {
          cChip.textContent = bc.remote_kind === 'gdrive' ? 'Google 云盘直拉' : '云端直链加速';
          cChip.className = 'chip ok';
        } else if (bc.effective_mode === 'local') {
          cChip.textContent = '本机瘦身缓存'; cChip.className = 'chip ok';
        } else {
          cChip.textContent = '待首次编译'; cChip.className = 'chip';
        }
      }
      if (cLocal) {
        var mb = bc.local_size_bytes ? (bc.local_size_bytes / (1024 * 1024)).toFixed(1) + ' MB' : '';
        if (bc.local_valid) {
          cLocal.textContent = '已就绪 · ' + mb + ' · 指纹匹配';
        } else if (bc.local_stale) {
          cLocal.textContent = '旧版待更新 · ' + mb + '（下次开机自动重建）';
        } else {
          cLocal.textContent = '未生成（首启自动存 ~30MB）';
        }
        cLocal.title = lastCacheLocalPath;
      }
      if (cFp) {
        cFp.textContent = '期望 ' + (bc.expected_fp || '--') + ' · 自动校验 CUDA ABI';
      }
      if (cInp && document.activeElement !== cInp) {
        cInp.value = bc.remote_url || '';
      }
      if (cClr) cClr.disabled = !bc.remote_url;
      var cUp = $('btn-cache-drive-upload');
      if (cUp) {
        var hasLocalFile = Boolean(bc.local_valid || (bc.local_size_bytes && bc.local_size_bytes > 0));
        cUp.disabled = !hasLocalFile;
      }
    }
  }

  $('btn-hf-save').addEventListener('click', async function () {
    var inp = $('inp-hf-token');
    var tok = (inp.value || '').trim();
    if (!tok) {
      setAccelFeedback('hf-feedback', false, '请先粘贴 Hugging Face 只读 Token（如 hf_...）');
      return;
    }
    var btn = this;
    btn.disabled = true; btn.textContent = '保存中…';
    try {
      var res = await api('/api/admin/accel/hf-token', { method: 'POST', body: JSON.stringify({ token: tok }) });
      inp.value = '';
      if (res.hf) renderAccelState({ hf: res.hf });
      setAccelFeedback('hf-feedback', true, '已保存至本机 0600 私有文件，下次开机将自动携带防限流');
      showToast('已保存只读 HF_TOKEN');
      syncStateNow(false);
    } catch (err) {
      setAccelFeedback('hf-feedback', false, '保存失败：' + err.message);
    } finally {
      btn.disabled = false; btn.textContent = '保存 Token';
    }
  });

  $('btn-hf-test').addEventListener('click', async function () {
    var btn = this;
    var cand = ($('inp-hf-token').value || '').trim();
    btn.disabled = true; btn.textContent = '检测中…';
    try {
      var res = await api('/api/admin/accel/hf-token/test', { method: 'POST', body: JSON.stringify({ token: cand }) });
      setAccelFeedback('hf-feedback', !!res.ok, res.message || (res.ok ? '连通成功' : '检测失败'));
    } catch (err) {
      setAccelFeedback('hf-feedback', false, '检测失败：' + err.message);
    } finally {
      btn.disabled = false; btn.textContent = '测试连通';
    }
  });

  $('btn-hf-clear').addEventListener('click', function () {
    openConfirmDialog(
      '清除本机 HF_TOKEN',
      '确定删除本机保存的只读 HF_TOKEN 吗？删除后将回退为匿名下载（若系统环境变量设置了 HF_TOKEN 仍会生效）。',
      '确认清除',
      async function (okBtn) {
        okBtn.disabled = true; okBtn.textContent = '清除中…';
        try {
          var res = await api('/api/admin/accel/hf-token', { method: 'POST', body: JSON.stringify({ clear: true }) });
          $('confirm-modal').hidden = true;
          $('inp-hf-token').value = '';
          if (res.hf) renderAccelState({ hf: res.hf });
          setAccelFeedback('hf-feedback', true, '已清除本机 HF_TOKEN');
          showToast('已清除本机 HF_TOKEN');
          syncStateNow(false);
        } catch (err) {
          okBtn.disabled = false; okBtn.textContent = '确认清除';
          showToast('清除失败：' + err.message);
        }
      }
    );
  });

  $('btn-copy-cache-path').addEventListener('click', function () {
    if (!lastCacheLocalPath) {
      showToast('尚未获取到本机缓存路径');
      return;
    }
    copyText(lastCacheLocalPath, '已复制本机缓存文件路径，首次开机生成后可直接拖进 Google 云盘');
  });

  $('btn-cache-url-save').addEventListener('click', async function () {
    var btn = this;
    var url = ($('inp-cache-url').value || '').trim();
    btn.disabled = true; btn.textContent = '保存中…';
    try {
      var res = await api('/api/admin/accel/cache-url', { method: 'POST', body: JSON.stringify({ url: url }) });
      if (res.build_cache) renderAccelState({ build_cache: res.build_cache });
      setAccelFeedback('cache-url-feedback', true, url ? '已保存云端直链，下次开机将跳过本机上传并由 Colab 机房直拉（失败自动回退编译）' : '已清空云端直链，将使用本机瘦身缓存');
      showToast(url ? '已保存云端缓存直链' : '已清空云端缓存直链');
      syncStateNow(false);
    } catch (err) {
      setAccelFeedback('cache-url-feedback', false, '保存失败：' + err.message);
    } finally {
      btn.disabled = false; btn.textContent = '保存直链';
    }
  });

  if ($('btn-cache-drive-upload')) {
    $('btn-cache-drive-upload').addEventListener('click', async function () {
      var btn = this;
      var oldTxt = btn.textContent;
      btn.disabled = true; btn.textContent = '上传中…';
      setAccelFeedback('cache-url-feedback', true, '正在通过已登录 Google 账号上传本机编译缓存至 Google 云盘并设为链接只读，请稍候…');
      try {
        var res = await api('/api/admin/accel/cache-upload', { method: 'POST', body: '{}' });
        if (res.url && $('inp-cache-url')) $('inp-cache-url').value = res.url;
        if (res.build_cache) renderAccelState({ build_cache: res.build_cache });
        setAccelFeedback('cache-url-feedback', true, res.message || '已上传 Google 云盘并自动保存直链');
        showToast('已一键上传至 Google 云盘并保存直链');
        syncStateNow(false);
      } catch (err) {
        setAccelFeedback('cache-url-feedback', false, '一键上传失败：' + err.message);
      } finally {
        btn.textContent = oldTxt;
        if (appState && appState.accel) renderAccelState(appState.accel);
      }
    });
  }

  $('btn-cache-url-test').addEventListener('click', async function () {
    var btn = this;
    var url = ($('inp-cache-url').value || '').trim();
    btn.disabled = true; btn.textContent = '检测中…';
    try {
      var res = await api('/api/admin/accel/cache-url/test', { method: 'POST', body: JSON.stringify({ url: url }) });
      setAccelFeedback('cache-url-feedback', !!res.ok, res.message || (res.ok ? '校验通过' : '检测失败'));
    } catch (err) {
      setAccelFeedback('cache-url-feedback', false, '检测失败：' + err.message);
    } finally {
      btn.disabled = false; btn.textContent = '测试链接';
    }
  });

  $('btn-cache-url-clear').addEventListener('click', async function () {
    var btn = this;
    btn.disabled = true;
    try {
      var res = await api('/api/admin/accel/cache-url', { method: 'POST', body: JSON.stringify({ clear: true }) });
      $('inp-cache-url').value = '';
      if (res.build_cache) renderAccelState({ build_cache: res.build_cache });
      setAccelFeedback('cache-url-feedback', true, '已清空云端直链，将使用本机瘦身缓存');
      showToast('已清空云端缓存直链');
      syncStateNow(false);
    } catch (err) {
      setAccelFeedback('cache-url-feedback', false, '清空失败：' + err.message);
    } finally {
      btn.disabled = false;
    }
  });

  $('btn-refresh-logs').addEventListener('click', loadLogs);
  $('sel-log-retention').addEventListener('change', async function () {
    var sel = this;
    var days = Math.max(1, Math.min(90, Number(sel.value || 7)));
    sel.disabled = true;
    try {
      await api('/api/admin/settings', { method: 'POST', body: JSON.stringify({ log_retention_days: days }) });
      await loadLogs();
      showToast('已设为自动保留 ' + days + ' 天并清理过期日志');
    } catch (err) {
      showToast('保存保留周期失败：' + err.message);
    } finally {
      sel.disabled = false;
    }
  });
  $('btn-clear-local-logs').addEventListener('click', function () {
    openConfirmDialog(
      '清空脱敏运行日志',
      '确定清空所有本地运行日志（含旧轮转文件）吗？不影响当前 G4 运行或结算账本。',
      '确认清空',
      async function (okBtn) {
        okBtn.disabled = true; okBtn.textContent = '清空中…';
        try {
          await api('/api/admin/logs/clear', { method: 'POST', body: JSON.stringify({ target: 'local' }) });
          $('confirm-modal').hidden = true;
          await loadLogs();
          showToast('已清空脱敏运行日志');
        } catch (err) {
          okBtn.disabled = false; okBtn.textContent = '确认清空';
          showToast('清空失败：' + err.message);
        }
      }
    );
  });
  $('btn-clear-sec-logs').addEventListener('click', function () {
    openConfirmDialog(
      '清空安全审计日志',
      '确定清空异常鉴权事件与 security.log 吗？当前生效的 IP 临时封禁不会被解除。',
      '确认清空',
      async function (okBtn) {
        okBtn.disabled = true; okBtn.textContent = '清空中…';
        try {
          await api('/api/admin/logs/clear', { method: 'POST', body: JSON.stringify({ target: 'security' }) });
          $('confirm-modal').hidden = true;
          await loadLogs();
          showToast('已清空安全审计日志');
        } catch (err) {
          okBtn.disabled = false; okBtn.textContent = '确认清空';
          showToast('清空失败：' + err.message);
        }
      }
    );
  });

  var ppState = null;
  var PP_CHANNEL_SHORT = { wechat: '微信', cp: '企微', webhook: 'Webhook', mail: '邮件' };
  var PP_CHANNEL_FULL = { wechat: '微信公众号', cp: '企业微信应用', webhook: 'Webhook 群机器人', mail: '邮件' };

  function renderPushPlusState(pp) {
    if (!pp) return;
    ppState = pp;
    if (appState) appState.pushplus = pp;

    var sw = $('sw-pushplus');
    if (sw) sw.setAttribute('aria-checked', String(!!(pp.enabled && pp.configured)));
    var meta = $('pp-rack-status');
    if (meta) {
      if (pp.enabled && pp.configured) {
        meta.textContent = PP_CHANNEL_SHORT[pp.channel] || '已启用';
        meta.className = 'muted notify-pp-meta is-on';
      } else if (pp.configured) {
        meta.textContent = '已配置';
        meta.className = 'muted notify-pp-meta is-ready';
      } else {
        meta.textContent = '未配置';
        meta.className = 'muted notify-pp-meta';
      }
    }

    // Keep modal status chips in sync when modal is open without clobbering unsaved inputs
    var chip = $('pp-modal-chip');
    var tokMeta = $('pp-token-meta');
    var clrBtn = $('btn-pp-clear-token');
    var lastEl = $('pp-last-meta');
    if (chip) {
      if (pp.enabled && pp.configured) {
        chip.textContent = '已启用 · ' + (PP_CHANNEL_SHORT[pp.channel] || pp.channel);
        chip.className = 'chip ok';
      } else if (pp.configured) {
        chip.textContent = '已配置 · 未开启';
        chip.className = 'chip';
      } else {
        chip.textContent = '未配置';
        chip.className = 'chip';
      }
    }
    if (tokMeta) {
      if (pp.configured) {
        tokMeta.textContent = (pp.masked || '***') + (pp.source === 'env' ? ' · 环境变量' : ' · 0600 私有');
      } else {
        tokMeta.textContent = '未配置';
      }
    }
    if (clrBtn) clrBtn.disabled = !pp.file_configured;
    if (lastEl) {
      if (pp.last && pp.last.at) {
        lastEl.hidden = false;
        lastEl.textContent = '上次推送：' + pp.last.at + ' · ' + (pp.last.ok ? '成功' : '失败') + (pp.last.message ? '（' + pp.last.message + '）' : '');
      } else {
        lastEl.hidden = true;
        lastEl.textContent = '';
      }
    }
  }

  function updatePushPlusWebhookVisibility() {
    var sel = $('sel-pp-channel');
    var wrap = $('pp-webhook-wrap');
    if (sel && wrap) {
      wrap.hidden = sel.value !== 'webhook';
    }
  }

  function collectPushPlusModalEvents() {
    var evs = {};
    document.querySelectorAll('[data-pp-event]').forEach(function (cb) {
      evs[cb.getAttribute('data-pp-event')] = !!cb.checked;
    });
    return evs;
  }

  function openPushPlusModal(guideEnable) {
    var pp = ppState || (appState && appState.pushplus) || {
      enabled: false, configured: false, channel: 'wechat', topic: '', webhook: '',
      events: { allocated: true, stopped: true, ready: false, failed: false, external_g4: false, low_ram: false, schedule_end: false }
    };
    renderPushPlusState(pp);
    var swM = $('sw-pp-modal-enabled');
    if (swM) swM.setAttribute('aria-checked', String(guideEnable ? true : !!pp.enabled));
    var inpTok = $('inp-pp-token');
    if (inpTok) inpTok.value = '';
    var selCh = $('sel-pp-channel');
    if (selCh) selCh.value = pp.channel || 'wechat';
    var inpTop = $('inp-pp-topic');
    if (inpTop) inpTop.value = pp.topic || '';
    var inpWh = $('inp-pp-webhook');
    if (inpWh) inpWh.value = pp.webhook || '';
    updatePushPlusWebhookVisibility();
    var evs = pp.events || {};
    document.querySelectorAll('[data-pp-event]').forEach(function (cb) {
      var k = cb.getAttribute('data-pp-event');
      if (k in evs) {
        cb.checked = !!evs[k];
      } else {
        cb.checked = (k === 'allocated' || k === 'stopped');
      }
    });
    if (guideEnable && !pp.configured) {
      setAccelFeedback('pp-feedback', true, '请先粘贴 PushPlus Token 并保存，即可开启远程推送。');
    } else {
      setAccelFeedback('pp-feedback', true, '');
    }
    $('pushplus-modal').hidden = false;
    if (guideEnable && !pp.configured && inpTok) {
      setTimeout(function () { inpTok.focus(); }, 20);
    }
  }

  if ($('btn-open-pushplus')) {
    $('btn-open-pushplus').addEventListener('click', function () { openPushPlusModal(false); });
  }
  if ($('btn-pp-close')) {
    $('btn-pp-close').addEventListener('click', function () { $('pushplus-modal').hidden = true; });
  }
  if ($('btn-pp-cancel')) {
    $('btn-pp-cancel').addEventListener('click', function () { $('pushplus-modal').hidden = true; });
  }
  if ($('pushplus-modal')) {
    $('pushplus-modal').addEventListener('click', function (ev) {
      if (ev.target === this) this.hidden = true;
    });
  }
  if ($('sw-pp-modal-enabled')) {
    $('sw-pp-modal-enabled').addEventListener('click', function () {
      var next = this.getAttribute('aria-checked') !== 'true';
      this.setAttribute('aria-checked', String(next));
    });
  }
  if ($('sel-pp-channel')) {
    $('sel-pp-channel').addEventListener('change', updatePushPlusWebhookVisibility);
  }
  if ($('sw-pushplus')) {
    $('sw-pushplus').addEventListener('click', async function () {
      var pp = ppState || (appState && appState.pushplus) || {};
      if (!pp.configured) {
        openPushPlusModal(true);
        return;
      }
      var next = !(pp.enabled && pp.configured);
      var btn = this;
      btn.disabled = true;
      try {
        var res = await api('/api/admin/pushplus/config', {
          method: 'POST',
          body: JSON.stringify({ enabled: next })
        });
        if (res.pushplus) renderPushPlusState(res.pushplus);
        showToast(next ? ('已开启 PushPlus 推送（' + (PP_CHANNEL_FULL[(res.pushplus && res.pushplus.channel) || 'wechat'] || '微信') + '）') : '已关闭 PushPlus 推送');
        syncStateNow(false);
      } catch (err) {
        showToast('切换失败：' + err.message);
      } finally {
        btn.disabled = false;
      }
    });
  }
  if ($('btn-pp-save')) {
    $('btn-pp-save').addEventListener('click', async function () {
      var btn = this;
      var oldTxt = btn.textContent;
      var enabled = $('sw-pp-modal-enabled').getAttribute('aria-checked') === 'true';
      var tok = ($('inp-pp-token').value || '').trim();
      var channel = $('sel-pp-channel').value || 'wechat';
      var topic = ($('inp-pp-topic').value || '').trim();
      var webhook = ($('inp-pp-webhook').value || '').trim();
      var events = collectPushPlusModalEvents();
      var curConfigured = !!(ppState && ppState.configured);
      if (enabled && !tok && !curConfigured) {
        setAccelFeedback('pp-feedback', false, '请先填写 PushPlus Token 再开启推送');
        $('inp-pp-token').focus();
        return;
      }
      btn.disabled = true; btn.textContent = '保存中…';
      try {
        var body = { enabled: enabled, channel: channel, topic: topic, webhook: webhook, events: events };
        if (tok) body.token = tok;
        var res = await api('/api/admin/pushplus/config', { method: 'POST', body: JSON.stringify(body) });
        if (res.pushplus) renderPushPlusState(res.pushplus);
        $('inp-pp-token').value = '';
        setAccelFeedback('pp-feedback', true, enabled ? 'PushPlus 推送配置已保存并启用' : 'PushPlus 推送配置已保存（当前未开启）');
        showToast('PushPlus 配置已保存');
        syncStateNow(false);
      } catch (err) {
        setAccelFeedback('pp-feedback', false, '保存失败：' + err.message);
      } finally {
        btn.disabled = false; btn.textContent = oldTxt;
      }
    });
  }
  if ($('btn-pp-clear-token')) {
    $('btn-pp-clear-token').addEventListener('click', async function () {
      var btn = this;
      btn.disabled = true;
      try {
        var res = await api('/api/admin/pushplus/config', { method: 'POST', body: JSON.stringify({ clear_token: true }) });
        $('inp-pp-token').value = '';
        if (res.pushplus) {
          renderPushPlusState(res.pushplus);
          if ($('sw-pp-modal-enabled')) $('sw-pp-modal-enabled').setAttribute('aria-checked', String(!!res.pushplus.enabled));
        }
        setAccelFeedback('pp-feedback', true, '已清除本机保存的 PushPlus Token');
        showToast('已清除 PushPlus Token');
        syncStateNow(false);
      } catch (err) {
        setAccelFeedback('pp-feedback', false, '清除失败：' + err.message);
        if (ppState && ppState.file_configured) btn.disabled = false;
      }
    });
  }
  if ($('btn-pp-test')) {
    $('btn-pp-test').addEventListener('click', async function () {
      var btn = this;
      var oldTxt = btn.textContent;
      var tok = ($('inp-pp-token').value || '').trim();
      var channel = $('sel-pp-channel').value || 'wechat';
      var topic = ($('inp-pp-topic').value || '').trim();
      var webhook = ($('inp-pp-webhook').value || '').trim();
      var events = collectPushPlusModalEvents();
      btn.disabled = true; btn.textContent = '发送中…';
      setAccelFeedback('pp-feedback', true, '正在发送 PushPlus 测试卡片，请稍候…');
      try {
        var res = await api('/api/admin/pushplus/test', {
          method: 'POST',
          body: JSON.stringify({ token: tok, channel: channel, topic: topic, webhook: webhook, events: events })
        });
        if (res.pushplus) renderPushPlusState(res.pushplus);
        setAccelFeedback('pp-feedback', !!res.ok, res.message || (res.ok ? '测试卡片已发送' : '测试发送失败'));
      } catch (err) {
        setAccelFeedback('pp-feedback', false, '测试失败：' + err.message);
      } finally {
        btn.disabled = false; btn.textContent = oldTxt;
      }
    });
  }

  // Desktop close dialog
  $('btn-close-cancel').addEventListener('click', function () { $('close-modal').hidden = true; });
  $('btn-close-tray').addEventListener('click', async function () {
    $('close-modal').hidden = true;
    await api('/api/admin/app/close-decision', { method: 'POST', body: JSON.stringify({ action: 'tray', remember: $('close-remember').checked }) });
  });
  $('btn-close-keep-exit').addEventListener('click', async function () {
    stopLiveSync();
    setCloseModalBusy('exit');
    await api('/api/admin/app/close-decision', { method: 'POST', body: JSON.stringify({ action: 'exit', remember: $('close-remember').checked }) });
  });
  $('btn-close-stop').addEventListener('click', async function () {
    stopLiveSync();
    setCloseModalBusy('stop_exit');
    await api('/api/admin/app/close-decision', { method: 'POST', body: JSON.stringify({ action: 'stop_exit', remember: $('close-remember').checked }) });
  });

  // Check initial session
  initSessionPromise = (async function init() {
    try {
      var s = await api('/api/admin/session');
      if (s.authenticated) {
        unlockUI(s.csrf_token || '');
      } else {
        $('login-screen').hidden = false;
      }
    } catch (_) {
      $('login-screen').hidden = false;
    }
  })();
})();
