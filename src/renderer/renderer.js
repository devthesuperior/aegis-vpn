const YT_ADFREE_COUNTRIES = new Set(['AL', 'MD', 'RU', 'MM', 'BY']);

const state = {
  isAdmin: false,
  settings: {
    dnsMode: 'cloudflare_sec',
    blockOutsideDns: true,
    blockIpv6: true,
    killSwitch: false,
    includeVpnGateExtras: true,
    favorites: [],
  },
  servers: [],
  selectedServer: null,
  userPinnedServer: false,
  vpnStatus: {
    state: 'DISCONNECTED',
    server: null,
    tunnelIp: null,
    connectedAt: null,
    killSwitchArmed: false,
  },
  trafficHistory: Array.from({ length: 45 }, () => ({ rx: 0, tx: 0 })),
  logs: [],
  timerInterval: null,
  promptedUpdateVersion: null,
};

const $ = (id) => document.getElementById(id);

function showToast(msg, isError = false) {
  const wrap = $('toastContainer');
  const el = document.createElement('div');
  el.className = `toast ${isError ? 'error' : ''}`;
  el.textContent = msg;
  wrap.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

function formatRate(bps) {
  const kbps = bps / 1024;
  if (kbps >= 1024) return `${(kbps / 1024).toFixed(2)} MB/s`;
  return `${kbps.toFixed(1)} KB/s`;
}

function formatBytes(bytes) {
  if (!bytes) return '0 MB';
  const mb = bytes / (1024 * 1024);
  if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GB`;
  return `${mb.toFixed(1)} MB`;
}

function formatBandwidth(bps) {
  if (!bps) return '—';
  const mbps = bps / 1e6;
  return `${mbps.toFixed(1)} Mbps`;
}

function formatDuration(ms) {
  const s = Math.max(0, Math.floor(ms / 1000));
  const hh = String(Math.floor(s / 3600)).padStart(2, '0');
  const mm = String(Math.floor((s % 3600) / 60)).padStart(2, '0');
  const ss = String(s % 60).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/* Navigation */
function switchView(viewName) {
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.view === viewName);
  });
  document.querySelectorAll('.view').forEach((v) => {
    v.classList.toggle('active', v.id === `view-${viewName}`);
  });
}

/* Traffic Chart */
function drawTrafficChart() {
  const canvas = $('trafficCanvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const w = canvas.width;
  const h = canvas.height;
  ctx.clearRect(0, 0, w, h);

  // Subtle horizontal grid
  ctx.strokeStyle = 'rgba(148, 163, 184, 0.1)';
  ctx.lineWidth = 1;
  for (let i = 1; i <= 3; i++) {
    const y = (h / 4) * i;
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(w, y);
    ctx.stroke();
  }

  const maxVal = Math.max(
    10 * 1024,
    ...state.trafficHistory.map((p) => Math.max(p.rx, p.tx))
  );

  const drawSeries = (key, stroke, fill) => {
    const pts = state.trafficHistory;
    ctx.beginPath();
    pts.forEach((pt, idx) => {
      const x = (idx / (pts.length - 1)) * w;
      const y = h - 10 - (pt[key] / maxVal) * (h - 24);
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = stroke;
    ctx.lineWidth = 2.2;
    ctx.stroke();

    ctx.lineTo(w, h);
    ctx.lineTo(0, h);
    ctx.closePath();
    ctx.fillStyle = fill;
    ctx.fill();
  };

  drawSeries('rx', '#22d3ee', 'rgba(34, 211, 238, 0.14)');
  drawSeries('tx', '#10b981', 'rgba(16, 185, 129, 0.12)');
}

/* System & IP Refresh */
async function refreshSystemInfo() {
  try {
    const info = await window.aegis.getSystemInfo();
    state.isAdmin = info.isAdmin;
    const isLinux = info.platform === 'linux';
    $('versionPill').textContent = `v${info.appVersion || '1.0.0'}`;

    const badge = $('adminBadge');
    badge.classList.remove('admin-ok', 'admin-warn');
    if (info.isAdmin) {
      badge.classList.add('admin-ok');
      $('adminBadgeText').textContent = isLinux ? 'Root Shield Active' : 'Admin Shield Active';
    } else {
      badge.classList.add('admin-warn');
      $('adminBadgeText').textContent = isLinux ? 'Elevate (pkexec) to Connect' : 'Elevate (UAC) to Connect';
    }

    if (isLinux) {
      $('postureEngineDesc').textContent = info.openvpnAvailable
        ? 'Linux OpenVPN (/dev/net/tun) ready'
        : 'Install openvpn: sudo apt install openvpn';
    } else if (info.openvpnAvailable) {
      $('postureEngineDesc').textContent = 'OpenVPN 2.5 + Signed TAP-Windows6';
    } else {
      $('postureEngineDesc').textContent = 'OpenVPN binary missing';
    }

    if (info.killSwitchStatus?.staleRecoveryNeeded) {
      showToast('Detected active Kill Switch rules from previous session. You can reset them in Security.', true);
    }

    if (info.publicIp) {
      $('sidebarIp').textContent = info.publicIp.ip;
      $('sidebarIpMeta').textContent = `${info.publicIp.countryCode} · ${info.publicIp.isp}`;
    } else {
      $('sidebarIp').textContent = 'Unavailable';
      $('sidebarIpMeta').textContent = 'Could not reach IP resolver';
    }
  } catch (err) {
    showToast(`System check failed: ${err.message}`, true);
  }
}

/* Settings Sync */
function syncSettingsUI() {
  const s = state.settings;
  $('quickKillSwitch').checked = Boolean(s.killSwitch);
  $('secKillSwitch').checked = Boolean(s.killSwitch);
  $('quickDnsBlock').checked = Boolean(s.blockOutsideDns);
  $('secDnsBlock').checked = Boolean(s.blockOutsideDns);
  $('quickIpv6Block').checked = Boolean(s.blockIpv6);
  $('secIpv6Block').checked = Boolean(s.blockIpv6);
  $('quickAdBlock').checked = s.adBlock !== false;
  $('secAdBlock').checked = s.adBlock !== false;
  $('secAdBlockAlwaysOn').checked = Boolean(s.adBlockAlwaysOn);
  $('secDnsMode').value = s.dnsMode || 'adguard';
  $('secAutoReconnect').checked = s.autoReconnect !== false;
  $('secIncludeExtras').checked = s.includeVpnGateExtras !== false;

  const dnsLabel = $('secDnsMode').selectedOptions[0]?.textContent || s.dnsMode;
  $('postureDnsDesc').textContent = `${s.blockOutsideDns ? 'block-outside-dns + ' : ''}${dnsLabel}`;

  if (state.vpnStatus.killSwitchArmed) {
    $('postureKsDesc').textContent = 'ARMED (Non-VPN traffic blocked)';
    $('postureKsIcon').className = 'posture-icon emerald';
  } else if (s.killSwitch) {
    $('postureKsDesc').textContent = 'Enabled (Arms automatically on connect)';
    $('postureKsIcon').className = 'posture-icon cyan';
  } else {
    $('postureKsDesc').textContent = 'Standby (Toggle to lock outbound)';
    $('postureKsIcon').className = 'posture-icon amber';
  }

  refreshAdBlockStatus();
}

async function refreshAdBlockStatus() {
  try {
    const ad = await window.aegis.getAdBlockStatus();
    const enabled = state.settings.adBlock !== false;
    if (ad.active) {
      $('postureAdDesc').textContent = `Active · ${ad.domainCount.toLocaleString()} domains`;
      $('postureAdIcon').className = 'posture-icon emerald';
    } else if (enabled) {
      $('postureAdDesc').textContent = `Armed on connect (${ad.domainCount.toLocaleString()} domains)`;
      $('postureAdIcon').className = 'posture-icon cyan';
    } else {
      $('postureAdDesc').textContent = 'Disabled';
      $('postureAdIcon').className = 'posture-icon amber';
    }
  } catch {
    // ignore
  }
}

async function applySettings(partial) {
  state.settings = await window.aegis.updateSettings(partial);
  syncSettingsUI();
}

/* VPN Status UI */
function renderVpnStatus(status) {
  state.vpnStatus = status;
  const st = status.state || 'DISCONNECTED';

  const pill = $('heroStatusPill');
  const orb = $('btnHeroConnect');
  const ring2 = $('orbRing2');
  const ring3 = $('orbRing3');

  pill.className = 'status-pill';
  orb.className = 'orb-button';
  ring2.classList.remove('spin', 'secured');
  ring3.classList.remove('spin', 'secured');

  if (st === 'CONNECTED') {
    pill.classList.add('connected');
    orb.classList.add('connected');
    ring2.classList.add('secured');
    ring3.classList.add('secured');
    $('heroStatusText').textContent = 'SECURED';
    $('orbActionLabel').textContent = 'DISCONNECT';
    $('btnQuickConnect').textContent = 'Disconnect Tunnel';
    $('btnQuickConnect').className = 'btn btn-danger';
  } else if (st === 'CONNECTING' || st === 'DISCONNECTING') {
    pill.classList.add('connecting');
    orb.classList.add('connecting');
    ring2.classList.add('spin');
    ring3.classList.add('spin');
    $('heroStatusText').textContent = st;
    $('orbActionLabel').textContent = st === 'CONNECTING' ? 'CANCEL' : 'STOPPING';
    $('btnQuickConnect').textContent = 'Cancel Connection';
    $('btnQuickConnect').className = 'btn btn-danger';
  } else {
    if (st === 'ERROR') pill.classList.add('error');
    $('heroStatusText').textContent = st;
    $('orbActionLabel').textContent = 'CONNECT';
    $('btnQuickConnect').textContent = 'Quick Connect';
    $('btnQuickConnect').className = 'btn btn-primary';
  }

  const errBox = $('heroErrorBanner');
  if (st === 'ERROR' && status.error) {
    errBox.textContent = status.error;
    errBox.classList.remove('hidden');
  } else {
    errBox.classList.add('hidden');
  }

  const srv = status.server || state.selectedServer;
  if (status.statusNote && st === 'CONNECTING') {
    $('heroServerName').textContent = srv ? `${srv.countryLong || srv.countryCode} · ${srv.hostname}` : 'Preparing Adapter';
    $('heroServerSub').textContent = status.statusNote;
  } else if (srv) {
    $('heroServerName').textContent = `${srv.countryLong || srv.countryCode} · ${srv.hostname}`;
    $('heroServerSub').textContent = `${srv.ip}:${srv.port || 443}/${(srv.proto || 'tcp').toUpperCase()} · ${srv.cipher || 'AES-128-CBC'}`;
  } else {
    $('heroServerName').textContent = 'No Server Selected';
    $('heroServerSub').textContent = 'Select a node or click Connect for fastest ProxyFreeOnly relay';
  }

  $('metricTunnelIp').textContent = status.tunnelIp || '—';

  clearInterval(state.timerInterval);
  if (st === 'CONNECTED' && status.connectedAt) {
    const startMs = new Date(status.connectedAt).getTime();
    const tick = () => {
      $('sessionTimer').textContent = formatDuration(Date.now() - startMs);
    };
    tick();
    state.timerInterval = setInterval(tick, 1000);
  } else {
    $('sessionTimer').textContent = '00:00:00';
  }

  syncSettingsUI();
  renderServersTable();
}

/* Server Loading & Filtering */
async function loadServers() {
  $('feedMetaBar').textContent = 'Fetching servers from ProxyFreeOnly API & live relays...';
  try {
    const { servers, stats } = await window.aegis.fetchServers({
      includeVpnGateExtras: state.settings.includeVpnGateExtras,
    });
    state.servers = servers;
    $('serverCountBadge').textContent = String(servers.length);

    // Populate country dropdown
    const countries = new Map();
    servers.forEach((s) => {
      if (!countries.has(s.countryCode)) countries.set(s.countryCode, s.countryLong);
    });
    const select = $('countryFilter');
    const prev = select.value;
    select.innerHTML = '<option value="ALL">All Countries</option>';
    Array.from(countries.entries())
      .sort((a, b) => a[1].localeCompare(b[1]))
      .forEach(([cc, name]) => {
        const opt = document.createElement('option');
        opt.value = cc;
        opt.textContent = `${name} (${cc})`;
        select.appendChild(opt);
      });
    if (countries.has(prev)) select.value = prev;

    const modeLabel =
      stats.feedMode === 'cache'
        ? ' · Offline Fallback: Local Cache'
        : stats.feedMode === 'seed'
        ? ' · Offline Fallback: Bootstrap Seed'
        : ' · Live API';

    $('feedMetaBar').textContent =
      `Loaded ${stats.total} unique nodes (${stats.proxyFreeOnlyCount} from ProxyFreeOnly, ` +
      `${stats.verifiedConfigCount} with verified .ovpn, ${stats.countries} countries${modeLabel})`;

    if (!state.selectedServer && servers.length > 0) {
      state.selectedServer = servers[0];
      renderVpnStatus(state.vpnStatus);
    }
    renderServersTable();
  } catch (err) {
    $('feedMetaBar').textContent = `Feed error: ${err.message}`;
    showToast(`Failed to fetch servers: ${err.message}`, true);
  }
}

function getFilteredServers() {
  const q = $('serverSearch').value.trim().toLowerCase();
  const country = $('countryFilter').value;
  const source = $('sourceFilter').value;
  const sort = $('sortBy').value;
  const favs = new Set(state.settings.favorites || []);

  let list = state.servers.filter((s) => {
    if (country !== 'ALL' && s.countryCode !== country) return false;
    if (source === 'PFO' && !s.source.startsWith('ProxyFreeOnly')) return false;
    if (source === 'REACHABLE' && s.reachable !== true) return false;
    if (source === 'VERIFIED' && !s.hasVerifiedConfig) return false;
    if (source === 'YT_ADFREE' && !YT_ADFREE_COUNTRIES.has(s.countryCode)) return false;
    if (source === 'CUSTOM' && !s.isCustom) return false;
    if (source === 'FAV' && !favs.has(s.ip)) return false;
    if (q) {
      const hay = `${s.hostname} ${s.ip} ${s.countryCode} ${s.countryLong} ${s.operator}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  list.sort((a, b) => {
    if (sort === 'ping') {
      const pa = a.liveLatencyMs ?? a.ping ?? 99999;
      const pb = b.liveLatencyMs ?? b.ping ?? 99999;
      return pa - pb;
    }
    if (sort === 'speed') return (b.speedBps || 0) - (a.speedBps || 0);
    if (sort === 'uptime') return (b.uptime || 0) - (a.uptime || 0);
    // Prioritize tested reachable nodes slightly if sorting by score
    return (b.score || 0) - (a.score || 0);
  });

  return list;
}

function renderServersTable() {
  const tbody = $('serverTableBody');
  const list = getFilteredServers();
  const favs = new Set(state.settings.favorites || []);
  const activeIp = state.vpnStatus.server?.ip;

  if (list.length === 0) {
    tbody.innerHTML = '<tr><td colspan="8" class="empty-cell">No servers match your current filters.</td></tr>';
    return;
  }

  const fragment = document.createDocumentFragment();
  list.slice(0, 250).forEach((s) => {
    const tr = document.createElement('tr');
    if (activeIp === s.ip) tr.className = 'active-row';

    const lat = s.liveLatencyMs ?? s.ping;
    let latClass = 'lat-unk';
    let latText = 'Untested';
    if (s.reachable === false) {
      latClass = 'lat-bad';
      latText = 'Offline';
    } else if (lat != null) {
      latText = `${lat} ms`;
      latClass = lat < 90 ? 'lat-good' : lat < 200 ? 'lat-mid' : 'lat-bad';
    }

    const srcClass =
      s.source === 'ProxyFreeOnly + Verified'
        ? 'verified'
        : s.source === 'ProxyFreeOnly'
        ? 'pfo'
        : 'vpngate';

    const isConnected = activeIp === s.ip && state.vpnStatus.state === 'CONNECTED';

    tr.innerHTML = `
      <td><button class="star-btn ${favs.has(s.ip) ? 'fav' : ''}" data-action="fav" title="Favorite">&#9733;</button></td>
      <td>
        <div class="node-cell">
          <span class="cc-badge">${escapeHtml(s.countryCode)}</span>
          <div>
            <div class="node-title">${escapeHtml(s.countryLong)} · ${escapeHtml(s.hostname)}</div>
            <div class="node-sub">${escapeHtml(s.ip)}</div>
          </div>
        </div>
      </td>
      <td>
        <span class="tag ${srcClass}">${escapeHtml(s.source)}</span>
        ${YT_ADFREE_COUNTRIES.has(s.countryCode) ? '<span class="tag verified" style="margin-left:4px">YT Ad-Free</span>' : ''}
      </td>
      <td class="node-sub">${escapeHtml((s.detectedProto || s.proto || 'tcp').toUpperCase())} : ${escapeHtml(s.detectedPort || s.port || 443)}</td>
      <td><span class="lat-pill ${latClass}">${escapeHtml(latText)}</span></td>
      <td>${escapeHtml(formatBandwidth(s.speedBps))}</td>
      <td>${escapeHtml((s.score || 0).toLocaleString())}</td>
      <td style="text-align:right">
        ${s.isCustom ? '<button class="btn btn-danger btn-sm" data-action="remove" title="Remove custom profile">Del</button>' : ''}
        <button class="btn btn-ghost btn-sm" data-action="inspect" title="Inspect sanitized .ovpn">.ovpn</button>
        <button class="btn ${isConnected ? 'btn-danger' : 'btn-primary'} btn-sm" data-action="connect">
          ${isConnected ? 'Disconnect' : 'Connect'}
        </button>
      </td>
    `;

    tr.querySelector('[data-action="fav"]').addEventListener('click', () => {
      const next = new Set(state.settings.favorites || []);
      if (next.has(s.ip)) next.delete(s.ip);
      else next.add(s.ip);
      applySettings({ favorites: Array.from(next) });
      renderServersTable();
    });

    const removeBtn = tr.querySelector('[data-action="remove"]');
    if (removeBtn) {
      removeBtn.addEventListener('click', async () => {
        await window.aegis.removeCustomServer(s.id);
        showToast(`Removed ${s.hostname}`);
        loadServers();
      });
    }
    tr.querySelector('[data-action="inspect"]').addEventListener('click', () => openOvpnPreview(s));
    tr.querySelector('[data-action="connect"]').addEventListener('click', () => {
      if (isConnected) {
        handleDisconnect();
      } else {
        state.userPinnedServer = true;
        switchView('dashboard');
        handleConnect(s);
      }
    });

    fragment.appendChild(tr);
  });

  tbody.innerHTML = '';
  tbody.appendChild(fragment);
}

/* Probe Live Latency */
async function handleProbeAll() {
  const targets = getFilteredServers().slice(0, 120);
  if (targets.length === 0) return;

  $('probeBanner').classList.remove('hidden');
  $('probeBannerText').textContent = `Probing ${targets.length} relays...`;
  $('probeProgressFill').style.width = '0%';
  $('btnProbeAll').disabled = true;

  try {
    const results = await window.aegis.probeServers(targets);
    const byIp = new Map(results.map((r) => [r.ip, r]));
    state.servers.forEach((s) => {
      const r = byIp.get(s.ip);
      if (r) {
        s.reachable = r.reachable;
        s.liveLatencyMs = r.liveLatencyMs;
        if (r.detectedPort) s.detectedPort = r.detectedPort;
        if (r.detectedProto) s.detectedProto = r.detectedProto;
      }
    });
    const onlineCount = results.filter((r) => r.reachable).length;
    showToast(`Probe complete: ${onlineCount}/${targets.length} relays reachable.`);
    renderServersTable();
  } catch (err) {
    showToast(`Probe error: ${err.message}`, true);
  } finally {
    $('btnProbeAll').disabled = false;
    setTimeout(() => $('probeBanner').classList.add('hidden'), 1200);
  }
}

/* Connect / Disconnect */
async function handleConnect(server) {
  if (!state.isAdmin) {
    $('adminModal').classList.remove('hidden');
    return;
  }

  let target = server;
  if (!target) {
    // Pick top 3 reachable relays for automatic failover connect
    let online = state.servers.filter((s) => s.reachable === true);
    if (online.length === 0) {
      const candidates = state.servers.slice(0, 18);
      if (candidates.length === 0) {
        showToast('No servers loaded yet.', true);
        return;
      }
      showToast('Scanning top relays for fastest connection...');
      const results = await window.aegis.probeServers(candidates);
      const byIp = new Map(results.map((r) => [r.ip, r]));
      candidates.forEach((c) => {
        const r = byIp.get(c.ip);
        if (r) Object.assign(c, r);
      });
      online = candidates.filter((c) => c.reachable);
      if (online.length === 0) {
        showToast('No relays responded in quick scan. Try probing the full server list.', true);
        return;
      }
    }
    online.sort((a, b) => (a.liveLatencyMs ?? 999) - (b.liveLatencyMs ?? 999));
    const failoverGroup = online.slice(0, 3);
    state.selectedServer = failoverGroup[0];
    renderVpnStatus(state.vpnStatus);
    try {
      await window.aegis.connectWithFailover(failoverGroup, state.settings);
    } catch (err) {
      if (String(err.message).includes('ADMIN_REQUIRED')) {
        $('adminModal').classList.remove('hidden');
      } else {
        showToast(`Failover connect error: ${err.message}`, true);
      }
    }
    return;
  }

  state.selectedServer = target;
  renderVpnStatus(state.vpnStatus);

  try {
    await window.aegis.connectVpn(target, state.settings);
  } catch (err) {
    if (String(err.message).includes('ADMIN_REQUIRED')) {
      $('adminModal').classList.remove('hidden');
    } else {
      showToast(`Connection error: ${err.message}`, true);
    }
  }
}

async function handleDisconnect() {
  try {
    await window.aegis.disconnectVpn();
  } catch (err) {
    showToast(`Disconnect error: ${err.message}`, true);
  }
}

/* Preview Sanitized Config */
async function openOvpnPreview(server) {
  try {
    const { config, meta } = await window.aegis.previewSanitizedConfig(server);
    $('ovpnModalTitle').textContent = `Sanitized Profile — ${server.hostname} (${server.ip})`;
    $('ovpnModalMeta').textContent =
      `Endpoint ${meta.remoteIp}:${meta.remotePort}/${meta.proto.toUpperCase()} · ` +
      `Stripped ${meta.strippedCount} untrusted directives · script-security=0`;
    $('ovpnModalCode').textContent = config;
    $('ovpnModal').classList.remove('hidden');
  } catch (err) {
    showToast(`Config sanitization failed: ${err.message}`, true);
  }
}

/* Logs */
function appendLog(entry) {
  state.logs.push(entry);
  if (state.logs.length > 400) state.logs.shift();
  const term = $('logTerminal');
  if (!term) return;
  const row = document.createElement('div');
  row.className = 'log-line';
  const time = entry.ts.slice(11, 19);
  row.innerHTML = `
    <span class="log-ts">${escapeHtml(time)}</span>
    <span class="log-lvl lvl-${escapeHtml(entry.level)}">[${escapeHtml(entry.level.toUpperCase())}]</span>
    <span>${escapeHtml(entry.message)}</span>
  `;
  term.appendChild(row);
  term.scrollTop = term.scrollHeight;
}

/* Diagnostics */
async function handleRunDiagnostics() {
  const box = $('diagResults');
  box.innerHTML = '<div class="diag-placeholder">Running public IP &amp; Windows DNS leak audit...</div>';
  try {
    const res = await window.aegis.runDiagnostics();
    const ipHtml = res.publicIp?.error
      ? `<span style="color:var(--red)">Error: ${escapeHtml(res.publicIp.error)}</span>`
      : `<div><strong>${escapeHtml(res.publicIp.ip)}</strong> (${escapeHtml(res.publicIp.country)} · ${escapeHtml(res.publicIp.city || '—')})</div>
         <div class="card-sub">ISP/ASN: ${escapeHtml(res.publicIp.isp)} ${escapeHtml(res.publicIp.asn)}</div>`;

    const adaptersHtml =
      res.dnsAdapters.length === 0
        ? '<div class="card-sub">No active IPv4 DNS adapters reported</div>'
        : res.dnsAdapters
            .map(
              (a) =>
                `<div><strong>${escapeHtml(a.adapter)}:</strong> <code>${escapeHtml(a.servers.join(', '))}</code></div>`
            )
            .join('');

    const ipv6Html = res.ipv6?.exposed
      ? `<div style="color:var(--amber)"><strong>Exposed:</strong> <code>${escapeHtml(res.ipv6.ipv6)}</code> (Will be blocked at OS firewall when connected)</div>`
      : `<div style="color:var(--emerald)"><strong>Protected / Blocked</strong> (No public IPv6 leak detected)</div>`;

    box.innerHTML = `
      <div class="diag-box">
        <h4>PUBLIC EXIT IPv4</h4>
        ${ipHtml}
      </div>
      <div class="diag-box">
        <h4>IPv6 LEAK CHECK</h4>
        ${ipv6Html}
      </div>
      <div class="diag-box">
        <h4>WINDOWS ADAPTER DNS SERVERS</h4>
        ${adaptersHtml}
      </div>
      <div class="diag-box">
        <h4>DNS RESOLUTION CHECK</h4>
        <div>Status: <strong style="color:${res.dnsResolveOk ? 'var(--emerald)' : 'var(--red)'}">
          ${res.dnsResolveOk ? `OK (${res.dnsLatencyMs} ms)` : 'Blocked / Offline'}
        </strong></div>
      </div>
    `;
  } catch (err) {
    box.innerHTML = `<div class="diag-placeholder">Diagnostics failed: ${escapeHtml(err.message)}</div>`;
  }
}

/* Wire Events */
function bindEvents() {
  $('btnMin').addEventListener('click', () => window.aegis.windowMinimize());
  $('btnMax').addEventListener('click', () => window.aegis.windowMaximize());
  $('btnClose').addEventListener('click', () => window.aegis.windowClose());

  $('adminBadge').addEventListener('click', () => {
    if (!state.isAdmin) $('adminModal').classList.remove('hidden');
  });

  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });

  $('btnBrowseServers').addEventListener('click', () => switchView('servers'));
  $('btnRefreshIp').addEventListener('click', () => refreshSystemInfo());

  const toggleAction = () => {
    if (state.vpnStatus.state === 'CONNECTED' || state.vpnStatus.state === 'CONNECTING') {
      handleDisconnect();
    } else {
      handleConnect(state.userPinnedServer ? state.selectedServer : null);
    }
  };
  $('btnHeroConnect').addEventListener('click', toggleAction);
  $('btnQuickConnect').addEventListener('click', () => {
    if (state.vpnStatus.state === 'CONNECTED' || state.vpnStatus.state === 'CONNECTING') {
      handleDisconnect();
    } else {
      handleConnect(null);
    }
  });
  $('btnConnectYtAdFree').addEventListener('click', async () => {
    if (!state.isAdmin) {
      $('adminModal').classList.remove('hidden');
      return;
    }
    if (state.vpnStatus.state === 'CONNECTED' || state.vpnStatus.state === 'CONNECTING') {
      await handleDisconnect();
    }
    const ytPool = state.servers.filter((s) => YT_ADFREE_COUNTRIES.has(s.countryCode));
    if (ytPool.length === 0) {
      showToast('No YouTube ad-free region relays currently in feed. Try refreshing servers.', true);
      return;
    }
    showToast('Scanning YouTube ad-free region nodes (AL/MD/RU/MM/BY)...');
    const results = await window.aegis.probeServers(ytPool.slice(0, 20));
    const byIp = new Map(results.map((r) => [r.ip, r]));
    ytPool.forEach((s) => {
      const r = byIp.get(s.ip);
      if (r) Object.assign(s, r);
    });
    const online = ytPool.filter((s) => s.reachable);
    if (online.length === 0) {
      showToast('No YouTube ad-free region relays responded right now.', true);
      return;
    }
    online.sort((a, b) => (a.liveLatencyMs ?? 999) - (b.liveLatencyMs ?? 999));
    const group = online.slice(0, 3);
    state.selectedServer = group[0];
    state.userPinnedServer = false;
    renderVpnStatus(state.vpnStatus);
    try {
      await window.aegis.connectWithFailover(group, state.settings);
    } catch (err) {
      showToast(`YT Ad-Free connect error: ${err.message}`, true);
    }
  });

  // Security toggles synced between sidebar and security page
  const bindDualToggle = (idA, idB, key) => {
    const handler = (e) => applySettings({ [key]: e.target.checked });
    $(idA).addEventListener('change', handler);
    $(idB).addEventListener('change', handler);
  };
  bindDualToggle('quickKillSwitch', 'secKillSwitch', 'killSwitch');
  bindDualToggle('quickDnsBlock', 'secDnsBlock', 'blockOutsideDns');
  bindDualToggle('quickIpv6Block', 'secIpv6Block', 'blockIpv6');
  bindDualToggle('quickAdBlock', 'secAdBlock', 'adBlock');

  $('secAdBlockAlwaysOn').addEventListener('change', (e) => applySettings({ adBlockAlwaysOn: e.target.checked }));
  $('btnRefreshAdBlock').addEventListener('click', async () => {
    $('btnRefreshAdBlock').disabled = true;
    $('btnRefreshAdBlock').textContent = 'Updating...';
    try {
      const st = await window.aegis.refreshAdBlockList();
      showToast(`Ad Blocker list updated: ${st.domainCount.toLocaleString()} domains.`);
      refreshAdBlockStatus();
    } catch (err) {
      showToast(`Ad Blocker update failed: ${err.message}`, true);
    } finally {
      $('btnRefreshAdBlock').disabled = false;
      $('btnRefreshAdBlock').textContent = 'Update List';
    }
  });

  $('secDnsMode').addEventListener('change', (e) => applySettings({ dnsMode: e.target.value }));
  $('secAutoReconnect').addEventListener('change', (e) => applySettings({ autoReconnect: e.target.checked }));
  $('secIncludeExtras').addEventListener('change', async (e) => {
    await applySettings({ includeVpnGateExtras: e.target.checked });
    loadServers();
  });

  $('btnResetFirewall').addEventListener('click', async () => {
    try {
      await window.aegis.emergencyResetKillSwitch();
      showToast('Windows Firewall rules reset cleanly.');
      refreshSystemInfo();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('btnRunDiagnostics').addEventListener('click', handleRunDiagnostics);

  // Server table filters
  $('serverSearch').addEventListener('input', renderServersTable);
  $('countryFilter').addEventListener('change', renderServersTable);
  $('sourceFilter').addEventListener('change', renderServersTable);
  $('sortBy').addEventListener('change', renderServersTable);
  $('btnRefreshServers').addEventListener('click', loadServers);
  $('btnProbeAll').addEventListener('click', handleProbeAll);
  $('btnImportOvpn').addEventListener('click', async () => {
    try {
      const res = await window.aegis.importCustomOvpn();
      if (!res.canceled && res.entry) {
        showToast(`Imported custom profile: ${res.entry.hostname}`);
        await loadServers();
      }
    } catch (err) {
      showToast(`Import rejected: ${err.message}`, true);
    }
  });

  // Logs
  $('btnClearLogs').addEventListener('click', () => {
    state.logs = [];
    $('logTerminal').innerHTML = '';
  });
  $('btnCopyLogs').addEventListener('click', async () => {
    const text = state.logs.map((l) => `${l.ts} [${l.level}] ${l.message}`).join('\n');
    await navigator.clipboard.writeText(text);
    showToast('Logs copied to clipboard.');
  });

  // Modals
  $('btnCloseOvpnModal').addEventListener('click', () => $('ovpnModal').classList.add('hidden'));
  $('btnCloseAdminModal').addEventListener('click', () => $('adminModal').classList.add('hidden'));
  $('btnDismissAdmin').addEventListener('click', () => $('adminModal').classList.add('hidden'));
  $('btnElevateNow').addEventListener('click', async () => {
    $('btnElevateNow').disabled = true;
    $('btnElevateNow').textContent = 'Waiting for UAC...';
    const res = await window.aegis.relaunchAsAdmin();
    if (!res?.ok) {
      $('btnElevateNow').disabled = false;
      $('btnElevateNow').textContent = 'Relaunch as Administrator (UAC)';
      showToast(res?.error || 'Administrator elevation was cancelled.', true);
    }
  });

  // Main process streams
  window.aegis.onVpnStatus((st) => {
    const prev = state.vpnStatus.state;
    renderVpnStatus(st);
    if (st.state === 'CONNECTED' && prev !== 'CONNECTED') {
      showToast(`Connected to ${st.server?.countryLong || st.server?.ip}`);
      setTimeout(refreshSystemInfo, 1500);
    } else if (st.state === 'DISCONNECTED' && prev !== 'DISCONNECTED') {
      setTimeout(refreshSystemInfo, 1000);
    }
  });

  window.aegis.onVpnTraffic((t) => {
    $('metricRxRate').textContent = formatRate(t.rxBps || 0);
    $('metricTxRate').textContent = formatRate(t.txBps || 0);
    $('metricTotalBytes').textContent = `${formatBytes(t.totalRx)} / ${formatBytes(t.totalTx)}`;
    state.trafficHistory.push({ rx: t.rxBps || 0, tx: t.txBps || 0 });
    if (state.trafficHistory.length > 45) state.trafficHistory.shift();
    drawTrafficChart();
  });

  window.aegis.onVpnLog((entry) => appendLog(entry));

  window.aegis.onProbeProgress((prog) => {
    $('probeBannerText').textContent = `Probing live relays: ${prog.completed} / ${prog.total}`;
    const pct = Math.round((prog.completed / Math.max(1, prog.total)) * 100);
    $('probeProgressFill').style.width = `${pct}%`;
  });

  // Updates & popup bindings
  $('btnCheckUpdates').addEventListener('click', () => {
    state.promptedUpdateVersion = null;
    window.aegis.checkForUpdates();
  });
  $('btnDownloadUpdate').addEventListener('click', () => window.aegis.downloadUpdate());
  $('btnInstallUpdate').addEventListener('click', () => window.aegis.installUpdate());
  $('btnModalDownload').addEventListener('click', () => window.aegis.downloadUpdate());
  $('btnModalInstall').addEventListener('click', () => window.aegis.installUpdate());
  $('btnCloseUpdateModal').addEventListener('click', () => $('updateModal').classList.add('hidden'));
  $('btnUpdateLater').addEventListener('click', () => $('updateModal').classList.add('hidden'));
  window.aegis.onUpdaterStatus((st) => renderUpdaterStatus(st));
}

function renderUpdaterStatus(st) {
  if (!st) return;
  $('updaterVersionInfo').textContent = `v${st.currentVersion}${st.latestVersion ? ` · Latest: v${st.latestVersion}` : ''}`;
  $('updaterModeSub').textContent =
    st.platform === 'linux'
      ? st.isAppImage
        ? 'Linux AppImage — In-app automatic updates enabled'
        : 'Linux Package — Checks releases and opens latest package'
      : st.isPortable
      ? 'Portable EXE — Checks releases and opens latest installer'
      : st.isPackaged
      ? 'Installed App — Automatic in-app download & install'
      : 'Development Mode — Update check active';

  const tag = $('updaterStateTag');
  tag.textContent = st.state.toUpperCase();
  tag.className = `tag ${st.state === 'available' || st.state === 'downloaded' ? 'verified' : 'pfo'}`;
  $('updaterMessage').textContent = st.message || 'Ready.';
  $('updaterReleaseNotes').textContent = st.releaseNotes || 'No release notes loaded yet.';

  $('updateBadge').classList.toggle('hidden', st.state !== 'available' && st.state !== 'downloaded');
  $('btnDownloadUpdate').classList.toggle('hidden', st.state !== 'available');
  $('btnInstallUpdate').classList.toggle('hidden', st.state !== 'downloaded');
  $('updateProgressWrap').classList.toggle('hidden', st.state !== 'downloading');
  if (st.state === 'downloading') {
    $('updateProgressText').textContent = `Downloading update: ${st.progress || 0}%`;
    $('updateProgressFill').style.width = `${st.progress || 0}%`;
  }

  // Update popup modal sync & auto-popup when a new version is detected
  if (st.state === 'available' && st.latestVersion && state.promptedUpdateVersion !== st.latestVersion) {
    state.promptedUpdateVersion = st.latestVersion;
    $('updateModalTitle').textContent = `Update Available — v${st.latestVersion}`;
    $('updateModalSubtitle').textContent = st.canAutoInstall
      ? `A new version (v${st.latestVersion}) is ready to download and install right inside AegisVPN.`
      : `A new version (v${st.latestVersion}) is available. Click Update Now to download the latest build.`;
    if (st.releaseNotes && st.releaseNotes.trim()) {
      $('updateModalNotes').textContent = st.releaseNotes.trim();
      $('updateModalNotes').classList.remove('hidden');
    } else {
      $('updateModalNotes').classList.add('hidden');
    }
    $('updateModalProgressWrap').classList.add('hidden');
    $('btnModalDownload').classList.remove('hidden');
    $('btnModalInstall').classList.add('hidden');
    $('btnUpdateLater').classList.remove('hidden');
    $('updateModal').classList.remove('hidden');
  } else if (st.state === 'downloading') {
    $('updateModalProgressWrap').classList.remove('hidden');
    $('updateModalProgressText').textContent = `Downloading update: ${st.progress || 0}%`;
    $('updateModalProgressFill').style.width = `${st.progress || 0}%`;
    $('btnModalDownload').classList.add('hidden');
    $('btnModalInstall').classList.add('hidden');
  } else if (st.state === 'downloaded') {
    $('updateModalTitle').textContent = `Update Ready — v${st.latestVersion}`;
    $('updateModalSubtitle').textContent = 'Download complete. Restart AegisVPN now to apply the update.';
    $('updateModalProgressWrap').classList.add('hidden');
    $('btnModalDownload').classList.add('hidden');
    $('btnModalInstall').classList.remove('hidden');
    $('updateModal').classList.remove('hidden');
  }
}

async function init() {
  bindEvents();
  drawTrafficChart();
  state.settings = await window.aegis.getSettings();
  syncSettingsUI();
  renderVpnStatus(await window.aegis.getVpnStatus());
  renderUpdaterStatus(await window.aegis.getUpdaterStatus());
  appendLog({ ts: new Date().toISOString(), level: 'security', message: 'AegisVPN initialized. Sanitizer & leak shields ready.' });
  await Promise.all([refreshSystemInfo(), loadServers()]);
}

init();
