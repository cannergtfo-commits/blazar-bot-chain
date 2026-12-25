'use strict';
// BBC Miner page. A one-time launch nonce arrives in the URL fragment (`#n=…`) and is
// exchanged for a session token (kept in memory only). The fragment is stripped first
// so it is never sent to the server or left in the address bar.
(function () {
  let token = '';
  const hash = location.hash.slice(1);
  try { history.replaceState(null, '', location.pathname); } catch (e) { /* ignore */ }
  const launchNonce = hash.startsWith('n=') ? hash.slice(2) : '';
  const $ = (id) => document.getElementById(id);
  const DEFAULT_NODE = 'http://127.0.0.1:8645/rpc';
  let S = null;            // last /api/state
  let busy = false;
  let hist = [];           // hashrate samples for the sparkline
  let uiMode = null;       // wallet card: null = auto, 'setup' = user asked to change
  let hwTab = null;        // 'cpu' | 'cuda' | 'opencl'
  let caps = { cpu: true, cuda: false, opencl: false };
  let devices = {};        // backend -> [names]
  let lastLogSeq = -1;

  async function api(path, body) {
    const opt = { headers: { 'X-BBC-Token': token } };
    if (body !== undefined) {
      opt.method = 'POST';
      opt.headers['Content-Type'] = 'application/json';
      opt.body = JSON.stringify(body);
    }
    const r = await fetch(path, opt);
    let j = {};
    try { j = await r.json(); } catch (e) { /* not json */ }
    if (!r.ok) throw new Error(j.error || ('Request failed (' + r.status + ')'));
    return j;
  }

  const fmtRate = (h) => {
    const u = ['H/s', 'kH/s', 'MH/s', 'GH/s', 'TH/s'];
    let i = 0;
    while (h >= 1000 && i < u.length - 1) { h /= 1000; i++; }
    return (i === 0 ? Math.round(h).toString() : h.toFixed(h >= 100 ? 0 : 2)) + ' ' + u[i];
  };
  const fmtBig = (x) => {
    if (x == null || !isFinite(x)) return '–';
    const u = ['', 'k', 'M', 'G', 'T', 'P', 'E'];
    let i = 0;
    while (x >= 1000 && i < u.length - 1) { x /= 1000; i++; }
    return (x >= 100 || i === 0 ? Math.round(x) : x.toFixed(1)) + u[i];
  };
  const fmtTime = (s) => {
    s = Math.floor(s);
    const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), x = s % 60;
    return (h ? h + 'h ' : '') + (h || m ? m + 'm ' : '') + x + 's';
  };
  const fmtDur = (s) => {
    if (!isFinite(s)) return '–';
    if (s < 90) return Math.round(s) + ' s';
    if (s < 5400) return Math.round(s / 60) + ' min';
    if (s < 172800) return (s / 3600).toFixed(1) + ' h';
    return (s / 86400).toFixed(1) + ' days';
  };
  const el = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  };

  function drawSpark() {
    const c = $('spark'), g = c.getContext('2d');
    g.clearRect(0, 0, c.width, c.height);
    if (hist.length < 2) return;
    const max = Math.max(...hist, 1) * 1.15;
    const step = c.width / 89;
    const y = (v) => c.height - 6 - (v / max) * (c.height - 14);
    const grad = g.createLinearGradient(0, 0, c.width, 0);
    grad.addColorStop(0, '#7c5cff'); grad.addColorStop(1, '#19d3ff');
    g.beginPath();
    hist.forEach((v, i) => { const x = (90 - hist.length + i) * step; i ? g.lineTo(x, y(v)) : g.moveTo(x, y(v)); });
    g.strokeStyle = grad; g.lineWidth = 2.5; g.lineJoin = 'round'; g.stroke();
    g.lineTo(c.width, c.height); g.lineTo((90 - hist.length) * step, c.height); g.closePath();
    g.fillStyle = 'rgba(124,92,255,.14)'; g.fill();
  }

  function setBanner(text, bad) {
    const b = $('banner');
    if (!text) { b.classList.add('hidden'); return; }
    b.textContent = text; b.className = 'banner' + (bad ? ' bad' : '');
  }

  function render(st) {
    S = st;
    const s = st.settings, m = st.miner, n = st.node;
    const running = m.state === 'running';
    $('ver').textContent = 'v' + st.version;
    $('netpill').textContent = s.network;

    // node pill
    const np = $('nodepill').querySelector('.dot');
    np.className = 'dot ' + (n.reachable ? 'on' : 'off');
    $('nodepilltext').textContent = n.reachable ? 'node · block ' + n.height : 'node offline';

    // banners
    if (n.network_mismatch) setBanner('The node is on "' + n.network + '" but you selected "' + s.network + '". Pick the matching network.', true);
    else if (!n.reachable && s.address) setBanner('Cannot reach the node at ' + s.node_url + '. Start your BBC node (with mining enabled), then try again.' + (n.error ? ' (' + n.error + ')' : ''), false);
    else if (m.state === 'stopped' && m.exit_code && m.message) setBanner(m.message, true);
    else setBanner('');

    // hero
    $('hashrate').textContent = running ? (m.hashrate > 0 ? fmtRate(m.hashrate) : 'Measuring…') : '0 H/s';
    const sd = $('statusdot');
    sd.className = 'dot ' + (running ? (m.retrying ? 'off' : 'run') : '');
    const gpuMining = running && s.backend !== 'cpu';
    const usageNow = (m.gpu_usage != null ? m.gpu_usage : s.gpu_usage) || 100;
    $('statustext').textContent = running
      ? (m.paused ? 'Paused · GPU usage ' + usageNow + '%'
        : (m.retrying ? 'Waiting for the node… (retrying)'
          : ('Mining · block ' + (m.job_height != null ? m.job_height : '…')
            + (gpuMining ? ' · GPU usage ' + usageNow + '%' : ''))))
      : (m.state === 'stopped' ? 'Stopped' : 'Idle');
    $('gpuusagetext').textContent = gpuMining
      ? ((m.paused ? 'Paused · ' : '') + 'GPU usage ' + usageNow + '%')
      : (s.backend !== 'cpu' ? 'GPU usage ' + usageNow + '%' : '');
    $('gpuusageline').classList.toggle('hidden', s.backend === 'cpu');
    const pauseBtn = $('pausebtn');
    pauseBtn.classList.toggle('hidden', !gpuMining);
    pauseBtn.textContent = m.paused ? 'Resume' : 'Pause';
    pauseBtn.disabled = busy || !gpuMining;
    if (running) { hist.push(m.hashrate); if (hist.length > 90) hist.shift(); } else if (hist.length) { hist = []; }
    drawSpark();
    const btn = $('startbtn');
    btn.textContent = running ? 'Stop mining' : 'Start mining';
    btn.className = 'btn xl ' + (running ? 'primary stop' : 'primary');
    btn.disabled = busy || (!running && !s.address);
    $('starthint').textContent = !s.address && !running ? 'Create a wallet or paste an address first.' : '';

    // stats
    $('s-accepted').textContent = m.accepted;
    $('s-rejected').textContent = m.rejected;
    $('s-rejected-sub').textContent = 'stale ' + m.stale + ' · invalid ' + m.invalid;
    const jh = m.job_height != null ? Math.max(m.job_height - 1, 0) : null;
    $('s-height').textContent = n.reachable ? (running && jh != null ? Math.max(n.height, jh) : n.height) : (jh != null ? jh : '–');
    $('s-diff').textContent = m.difficulty ? fmtBig(m.difficulty) : '–';
    $('s-uptime').textContent = running ? fmtTime(m.uptime_secs) : '–';
    if (st.estimate) {
      $('s-est').textContent = '1 block / ' + fmtDur(st.estimate.secs_per_block);
      $('s-est-sub').textContent = '≈ ' + (st.estimate.bbc_per_day >= 100 ? Math.round(st.estimate.bbc_per_day) : st.estimate.bbc_per_day.toFixed(2)) + ' BBC/day at ' + n.reward + ' BBC per block (statistics, not a promise)';
    } else {
      $('s-est').textContent = '–';
      $('s-est-sub').textContent = running ? 'measuring…' : 'needs a running miner';
    }

    if (st.data_dir_warning) setBanner(st.data_dir_warning, true);
    renderWallet(st, running);
    renderSettings(st, running);
    renderLog(st.logs);
  }

  function renderWallet(st, running) {
    const s = st.settings, n = st.node;
    const savedMode = uiMode === 'saved';
    const showSetup = !savedMode && (!s.address || uiMode === 'setup');
    $('wallet-view').classList.toggle('hidden', showSetup || savedMode);
    $('wallet-setup').classList.toggle('hidden', !showSetup);
    $('wallet-saved').classList.toggle('hidden', !savedMode);
    $('cancelchange').classList.toggle('hidden', !s.address || savedMode);
    if (s.address) {
      $('addr').textContent = s.address;
      const b = $('addrmode');
      if (st.address_mode === 'wallet') { b.textContent = 'Wallet created on this PC'; b.className = 'badge wallet'; }
      else { b.textContent = 'Receive-only (no key stored here)'; b.className = 'badge ro'; }
      $('walletfile').textContent = st.wallet_file
        ? 'Encrypted key file: ' + st.wallet_file + ' — back it up and keep your password safe.'
        : 'Coins mined to this address are controlled by whoever holds its key, not by this app.';
      const bal = st.balance;
      $('b-total').textContent = bal ? bal.total + ' BBC' : '–';
      $('b-mature').textContent = bal ? bal.mature + ' BBC' : '–';
      $('b-immature').textContent = bal ? bal.immature + ' BBC' : '–';
      $('maturehint').textContent = 'Mined coins stay immature for ' + n.maturity + ' blocks before they can be spent.' + (bal ? '' : ' (Balance appears when the node is reachable.)');
    }
    $('changeaddr').disabled = running;
    $('createbtn').disabled = running;
    $('usebtn').disabled = running;
    const list = $('walletlist');
    list.replaceChildren();
    (st.wallets || []).forEach((w) => {
      const b = el('button', 'btn small', 'Use my wallet ' + w.address.slice(0, 12) + '…' + w.address.slice(-6) + (w.weak_kdf ? ' ⚠ weak key-file protection' : ''));
      if (w.weak_kdf) b.title = 'This key file uses a cheaper password hash than this app creates. Move the funds to a new wallet made here.';
      b.addEventListener('click', () => act(() => api('/api/address', { address: w.address }), 'walleterr', () => { uiMode = null; }));
      list.appendChild(b);
    });
  }

  function renderSettings(st, running) {
    const s = st.settings;
    // networks
    const seg = $('netseg');
    seg.replaceChildren();
    st.networks.forEach((nw) => {
      const b = el('button', (s.network === nw.id ? 'sel ' : '') + (nw.enabled ? '' : 'locked'), (nw.enabled ? '' : '🔒 ') + nw.label);
      b.disabled = !nw.enabled || running;
      if (!nw.enabled) b.title = nw.note;
      b.addEventListener('click', () => act(() => api('/api/settings', { network: nw.id }), 'seterr'));
      seg.appendChild(b);
    });
    const cur = st.networks.find((x) => x.id === s.network);
    $('netnote').textContent = (cur ? cur.note + ' ' : '') + 'Mainnet is disabled until it launches.';

    // node
    const local = s.node_url === DEFAULT_NODE;
    document.querySelectorAll('#nodeseg button').forEach((b) => {
      const custom = b.dataset.mode === 'custom';
      b.classList.toggle('sel', custom ? !local || nodeCustomOpen : local && !nodeCustomOpen);
      b.disabled = running;
    });
    $('customnode').classList.toggle('hidden', local && !nodeCustomOpen);
    if (document.activeElement !== $('nodeurl')) $('nodeurl').value = s.node_url;
    $('applynode').disabled = running;

    // hardware
    const tabs = ['cpu'].concat(caps.cuda ? ['cuda'] : [], caps.opencl ? ['opencl'] : []);
    if (!hwTab || !tabs.includes(hwTab)) hwTab = tabs.includes(s.backend) ? s.backend : 'cpu';
    const hw = $('hwseg');
    hw.replaceChildren();
    const labels = { cpu: 'CPU', cuda: 'GPU · NVIDIA (CUDA)', opencl: 'GPU · OpenCL' };
    tabs.forEach((t) => {
      const b = el('button', hwTab === t ? 'sel' : '', labels[t]);
      b.disabled = running || (s.network === 'regtest' && t !== 'cpu');
      b.addEventListener('click', () => {
        hwTab = t;
        if (t === 'cpu') act(() => api('/api/settings', { backend: 'cpu' }), 'seterr');
        else loadDevices(t).then(() => act(() => api('/api/settings', { backend: t, device: s.device }), 'seterr'));
      });
      hw.appendChild(b);
    });
    if (tabs.length === 1) { const h = el('div', 'hint', 'This build mines on the CPU only. Use the GPU build of the app for graphics cards.'); hw.appendChild(h); }
    $('cpuopts').classList.toggle('hidden', hwTab !== 'cpu');
    $('gpuopts').classList.toggle('hidden', hwTab === 'cpu');
    const th = $('threads');
    th.max = st.cpu_cores;
    const cur_t = s.threads === 0 ? st.cpu_cores : s.threads;
    if (document.activeElement !== th) th.value = cur_t;
    $('threadsval').textContent = th.value + ' of ' + st.cpu_cores + ' threads';
    th.disabled = running;
    if (hwTab !== 'cpu') {
      const sel = $('devsel');
      const list = devices[hwTab] || [];
      sel.replaceChildren();
      list.forEach((name, i) => { const o = el('option', null, i + ': ' + name); o.value = i; sel.appendChild(o); });
      sel.value = String(s.device);
      sel.disabled = running || !list.length;
      $('gpuhint').textContent = list.length ? 'GPU mining needs at least 6 GB of video memory. One card at a time.' : (devices[hwTab + '_err'] || 'Looking for graphics cards…');
    }
    const gu = $('gpuusage');
    if (document.activeElement !== gu) gu.value = s.gpu_usage || 100;
    $('gpuusageval').textContent = gu.value + '%';
    document.querySelectorAll('#gpupresets button').forEach((b) => {
      b.classList.toggle('sel', parseInt(b.dataset.usage, 10) === parseInt(gu.value, 10));
    });
  }
  let nodeCustomOpen = false;

  function renderLog(lines) {
    if (!lines.length) return;
    const last = lines[lines.length - 1].seq;
    if (last === lastLogSeq) return;
    lastLogSeq = last;
    const box = $('log');
    const atBottom = box.scrollTop + box.clientHeight >= box.scrollHeight - 30;
    box.replaceChildren();
    lines.forEach((l) => {
      const d = el('div', 'l-' + l.level);
      const t = new Date(l.ts * 1000);
      d.appendChild(el('span', 't', t.toLocaleTimeString()));
      d.appendChild(document.createTextNode(l.msg));
      box.appendChild(d);
    });
    if (atBottom) box.scrollTop = box.scrollHeight;
  }

  async function loadDevices(b) {
    try {
      const r = await api('/api/devices?backend=' + b);
      devices[b] = r.devices || [];
      devices[b + '_err'] = r.error || '';
    } catch (e) { devices[b] = []; devices[b + '_err'] = e.message; }
  }

  async function act(fn, errId, after) {
    if (busy) return;
    busy = true;
    $(errId).textContent = '';
    try { const st = await fn(); if (after) after(); if (st && st.settings) render(st); }
    catch (e) { $(errId).textContent = e.message; }
    busy = false;
    if (S) render(S);
  }

  // ---------------------------------------------------------------- events
  $('startbtn').addEventListener('click', () => {
    const running = S && S.miner.state === 'running';
    act(() => api(running ? '/api/mine/stop' : '/api/mine/start', {}).then(() => api('/api/state')), 'starthint');
  });
  $('copybtn').addEventListener('click', () => {
    if (S && S.settings.address && navigator.clipboard) navigator.clipboard.writeText(S.settings.address);
    $('copybtn').textContent = 'Copied';
    setTimeout(() => { $('copybtn').textContent = 'Copy'; }, 1200);
  });
  $('changeaddr').addEventListener('click', () => { uiMode = 'setup'; render(S); });
  $('cancelchange').addEventListener('click', () => { uiMode = null; render(S); });
  function pwHint(p) {
    if (!p) return 'At least 12 characters. A short phrase of several words is strongest.';
    if (p.length < 12) return 'Too short (12 or more characters).';
    if (/^(.)\1+$/.test(p) || p === p[0].repeat(p.length)) return 'Too easy to guess.';
    return '';
  }
  $('pw1').addEventListener('input', () => {
    const h = pwHint($('pw1').value);
    $('pwhint').textContent = h || 'Looks good. Repeat it below, then tick the box.';
    $('pwhint').className = 'hint' + (h && $('pw1').value ? ' bad' : ($('pw1').value.length >= 12 ? ' good' : ''));
  });
  $('createbtn').addEventListener('click', () => {
    const a = $('pw1').value, b = $('pw2').value;
    if (a !== b) { $('walleterr').textContent = 'The two passwords do not match.'; return; }
    if (!$('pwsaved').checked) { $('walleterr').textContent = 'Tick the box to confirm you will save the key file. There is no recovery.'; return; }
    $('walleterr').textContent = 'Creating… (this takes a second)';
    act(async () => {
      const st = await api('/api/wallet/create', { password: a, confirm: b, saved: true });
      $('savedaddr').textContent = (st.settings && st.settings.address) || '';
      $('savedfile').textContent = st.wallet_file || '';
      $('pwkept').checked = false;
      $('pw1').value = ''; $('pw2').value = ''; $('pwsaved').checked = false; $('pwhint').textContent = '';
      uiMode = 'saved';
      return st;
    }, 'walleterr');
  });
  $('savedbtn').addEventListener('click', () => {
    if (!$('pwkept').checked) { $('walleterr').textContent = 'Tick the box once you have saved the file.'; return; }
    $('walleterr').textContent = '';
    uiMode = null;
    if (S) render(S);
  });
  $('usebtn').addEventListener('click', () => {
    act(() => api('/api/address', { address: $('pasteaddr').value }), 'walleterr', () => { $('pasteaddr').value = ''; uiMode = null; });
  });
  document.querySelectorAll('#nodeseg button').forEach((b) => b.addEventListener('click', () => {
    if (b.dataset.mode === 'local') { nodeCustomOpen = false; act(() => api('/api/settings', { node_url: DEFAULT_NODE }), 'seterr'); }
    else { nodeCustomOpen = true; render(S); $('nodeurl').focus(); }
  }));
  $('applynode').addEventListener('click', () => act(() => api('/api/settings', { node_url: $('nodeurl').value }), 'seterr', () => { nodeCustomOpen = false; }));
  $('threads').addEventListener('input', () => { $('threadsval').textContent = $('threads').value + ' of ' + (S ? S.cpu_cores : '') + ' threads'; });
  $('threads').addEventListener('change', () => {
    const v = parseInt($('threads').value, 10);
    act(() => api('/api/settings', { threads: S && v >= S.cpu_cores ? 0 : v }), 'seterr');
  });
  $('devsel').addEventListener('change', () => act(() => api('/api/settings', { device: parseInt($('devsel').value, 10) }), 'seterr'));
  function applyGpuUsage(v) {
    v = Math.max(10, Math.min(100, parseInt(v, 10) || 100));
    $('gpuusage').value = v;
    $('gpuusageval').textContent = v + '%';
    act(() => api('/api/settings', { gpu_usage: v }), 'seterr');
  }
  $('gpuusage').addEventListener('input', () => { $('gpuusageval').textContent = $('gpuusage').value + '%'; });
  $('gpuusage').addEventListener('change', () => applyGpuUsage($('gpuusage').value));
  document.querySelectorAll('#gpupresets button').forEach((b) => {
    b.addEventListener('click', () => applyGpuUsage(b.dataset.usage));
  });
  $('pausebtn').addEventListener('click', () => {
    const paused = !(S && S.miner && S.miner.paused);
    act(() => api('/api/settings', { paused: paused }), 'starthint');
  });

  // ---------------------------------------------------------------- loop
  async function redeem() {
    if (!launchNonce) {
      setBanner('Open the one-time address printed by the BBC Miner program (it is valid for about a minute).', true);
      return false;
    }
    try {
      const r = await fetch('/api/session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ nonce: launchNonce })
      });
      let j = {};
      try { j = await r.json(); } catch (e) { /* not json */ }
      if (!r.ok || !j.token) throw new Error(j.error || ('Request failed (' + r.status + ')'));
      token = j.token;
      return true;
    } catch (e) {
      setBanner('Could not start the session: ' + e.message + ' Open a fresh address from the program.', true);
      return false;
    }
  }
  async function tick() {
    if (!token) return;
    try {
      if (!busy) render(await api('/api/state'));
    } catch (e) { setBanner('Lost contact with the BBC Miner program: ' + e.message, true); }
  }
  (async () => {
    if (!await redeem()) return;
    try { const r = await api('/api/devices'); caps = r.backends || caps; } catch (e) { /* ignore */ }
    await tick();
    if (S && S.settings.backend !== 'cpu') { await loadDevices(S.settings.backend); hwTab = S.settings.backend; }
    setInterval(tick, 1000);
  })();
})();
