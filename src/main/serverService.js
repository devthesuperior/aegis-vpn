const net = require('net');
const fs = require('fs');
const path = require('path');
const { isValidIPv4, extractOvpnMeta, buildSynthesizedOvpn, sanitizeOvpnConfig } = require('./ovpnSanitizer');
const seedServers = require('./seedServers.json');

const PROXYFREEONLY_BASE =
  'https://proxyfreeonly.com/api/free-vpn-list?limit=500&sortBy=lastChecked&sortType=desc';
const PROXYFREEONLY_DATA_URL = 'https://proxyfreeonly.com/api/data/vpn-list?page=1';
const VPNGATE_URLS = [
  'https://www.vpngate.net/api/iphone/',
  'http://www.vpngate.net/api/iphone/',
];

const REGION_DISPLAY = new Intl.DisplayNames(['en'], { type: 'region' });

function getCountryName(code) {
  if (!code || typeof code !== 'string') return 'Unknown';
  const upper = code.trim().toUpperCase();
  if (upper.length !== 2) return upper;
  try {
    return REGION_DISPLAY.of(upper) || upper;
  } catch {
    return upper;
  }
}

async function fetchProxyFreeOnlyPage(page = 1) {
  const url = `${PROXYFREEONLY_BASE}&page=${page}`;
  const res = await fetch(url, {
    headers: {
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AegisVPN/1.1',
      Accept: 'application/json',
    },
    signal: AbortSignal.timeout(14000),
  });
  if (!res.ok) {
    throw new Error(`ProxyFreeOnly API HTTP ${res.status}`);
  }
  const data = await res.json();
  if (!Array.isArray(data)) {
    throw new Error('Unexpected ProxyFreeOnly API payload');
  }
  return data;
}

async function fetchProxyFreeOnlyCountry(countrySlug) {
  const where = encodeURIComponent(JSON.stringify({ country: countrySlug }));
  const url = `https://proxyfreeonly.com/api/data/vpn-list?page=1&where=${where}`;
  const res = await fetch(url, {
    headers: {
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AegisVPN/1.9',
      Accept: 'application/json',
    },
    signal: AbortSignal.timeout(12000),
  });
  if (!res.ok) throw new Error(`ProxyFreeOnly /data (${countrySlug}) HTTP ${res.status}`);
  const payload = await res.json();
  const items = Array.isArray(payload?.items) ? payload.items : [];
  return items.map((x) => ({
    vpn_servers: String(x.host || '').replace(/\.opengw\.net$/i, '') || `vpn-${x.ip}`,
    __0: x.ip,
    __1: 600000,
    __2: parseInt(String(x.latency || '').replace(/\D+/g, ''), 10) || null,
    __3: 50000000,
    __4: x.country?.countryCode || 'XX',
    __5: Number(x.upTime) || 0,
  }));
}

async function fetchProxyFreeOnlyFallback() {
  const res = await fetch(PROXYFREEONLY_DATA_URL, {
    headers: {
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AegisVPN/1.1',
      Accept: 'application/json',
    },
    signal: AbortSignal.timeout(12000),
  });
  if (!res.ok) throw new Error(`ProxyFreeOnly /data HTTP ${res.status}`);
  const payload = await res.json();
  const items = Array.isArray(payload?.items) ? payload.items : [];
  return items.map((x) => ({
    vpn_servers: String(x.host || '').replace(/\.opengw\.net$/i, '') || `vpn-${x.ip}`,
    __0: x.ip,
    __1: 500000,
    __2: parseInt(String(x.latency || '').replace(/\D+/g, ''), 10) || null,
    __3: 50000000,
    __4: x.country?.countryCode || 'XX',
    __5: Number(x.upTime) || 0,
  }));
}

async function fetchVpnGateMap() {
  let text = '';
  let lastErr = null;
  for (const url of VPNGATE_URLS) {
    try {
      const res = await fetch(url, {
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AegisVPN/1.1',
        },
        signal: AbortSignal.timeout(18000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      text = await res.text();
      if (text.includes('*vpn_servers')) break;
    } catch (err) {
      lastErr = err;
    }
  }
  if (!text) {
    throw lastErr || new Error('VPNGate feed unreachable');
  }

  const lines = text.split(/\r?\n/);
  const map = new Map();

  for (let i = 2; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('*') || line.startsWith('#')) continue;
    const parts = line.split(',');
    if (parts.length < 15) continue;

    const ip = parts[1].trim();
    if (!isValidIPv4(ip)) continue;

    const b64 = parts[14].trim();
    let rawOvpn = '';
    try {
      rawOvpn = Buffer.from(b64, 'base64').toString('utf-8');
    } catch {
      continue;
    }
    if (!rawOvpn.includes('<ca>')) continue;

    const meta = extractOvpnMeta(rawOvpn);
    map.set(ip, {
      hostname: parts[0].trim(),
      ip,
      score: Number(parts[2]) || 0,
      ping: parts[3] === '-' ? null : Number(parts[3]),
      speedBps: Number(parts[4]) || 0,
      countryLong: parts[5].trim() || getCountryName(parts[6]),
      countryCode: (parts[6] || 'XX').trim().toUpperCase(),
      sessions: Number(parts[7]) || 0,
      uptime: Number(parts[8]) || 0,
      totalUsers: Number(parts[9]) || 0,
      logType: parts[11].trim() || '2weeks',
      operator: parts[12].trim() || 'Volunteer Relay',
      rawOvpn,
      port: meta.port,
      proto: meta.proto,
      cipher: meta.cipher,
    });
  }
  return map;
}

function getCachePath(userDataDir) {
  return userDataDir ? path.join(userDataDir, 'servers-cache.json') : null;
}

function getCustomPath(userDataDir) {
  return userDataDir ? path.join(userDataDir, 'custom-servers.json') : null;
}

function loadCustomServers(userDataDir) {
  const p = getCustomPath(userDataDir);
  if (!p || !fs.existsSync(p)) return [];
  try {
    const list = JSON.parse(fs.readFileSync(p, 'utf-8'));
    return Array.isArray(list) ? list : [];
  } catch {
    return [];
  }
}

function saveCustomServer({ userDataDir, name, rawOvpn }) {
  const { meta } = sanitizeOvpnConfig(rawOvpn);
  const entry = {
    id: `custom-${meta.remoteIp}-${meta.remotePort}`,
    hostname: name || `Custom (${meta.remoteIp})`,
    ip: meta.remoteIp,
    score: 9999999,
    ping: null,
    speedBps: 0,
    countryCode: 'CU',
    countryLong: 'Custom Profile',
    uptime: 0,
    sessions: null,
    operator: 'User Imported .ovpn',
    logType: 'custom',
    port: meta.remotePort,
    proto: meta.proto,
    cipher: meta.cipher,
    rawOvpn,
    hasVerifiedConfig: true,
    isCustom: true,
    source: 'Custom .ovpn',
    reachable: null,
    liveLatencyMs: null,
    detectedPort: meta.remotePort,
  };
  const p = getCustomPath(userDataDir);
  if (p) {
    fs.mkdirSync(userDataDir, { recursive: true });
    const existing = loadCustomServers(userDataDir).filter((s) => s.id !== entry.id);
    existing.unshift(entry);
    fs.writeFileSync(p, JSON.stringify(existing, null, 2), 'utf-8');
  }
  return entry;
}

function removeCustomServer(userDataDir, id) {
  const p = getCustomPath(userDataDir);
  if (!p || !fs.existsSync(p)) return [];
  const next = loadCustomServers(userDataDir).filter((s) => s.id !== id);
  fs.writeFileSync(p, JSON.stringify(next, null, 2), 'utf-8');
  return next;
}

function saveServerCache(userDataDir, servers) {
  const p = getCachePath(userDataDir);
  if (!p || servers.length === 0) return;
  try {
    fs.mkdirSync(userDataDir, { recursive: true });
    // Store top 150 servers cleanly (strip rawOvpn if synthesized-compatible to keep cache fast/small)
    const compact = servers.slice(0, 150).map((s) => ({
      ...s,
      rawOvpn: s.isCustom ? s.rawOvpn : null,
    }));
    fs.writeFileSync(
      p,
      JSON.stringify({ savedAt: new Date().toISOString(), servers: compact }, null, 2),
      'utf-8'
    );
  } catch {
    // ignore disk cache failures
  }
}

function loadServerCache(userDataDir) {
  const p = getCachePath(userDataDir);
  if (!p || !fs.existsSync(p)) return null;
  try {
    const data = JSON.parse(fs.readFileSync(p, 'utf-8'));
    if (Array.isArray(data?.servers) && data.servers.length > 0) {
      return data;
    }
  } catch {
    // ignore
  }
  return null;
}

/**
 * Fetches ProxyFreeOnly server list with multi-source fallback, local caching,
 * bootstrap seed fallback, and user-imported custom .ovpn profiles.
 */
async function fetchAllServers({ includeVpnGateExtras = true, pages = 2, userDataDir = null } = {}) {
  const errors = [];
  const countrySlugs = ['india', 'albania', 'united-kingdom', 'germany'];
  const [pageSettled, countrySettled, vgMap] = await Promise.all([
    Promise.allSettled(Array.from({ length: pages }, (_, idx) => fetchProxyFreeOnlyPage(idx + 1))),
    Promise.allSettled(countrySlugs.map((slug) => fetchProxyFreeOnlyCountry(slug))),
    fetchVpnGateMap().catch((err) => {
      errors.push(`VPNGate feed unavailable: ${err.message}`);
      return new Map();
    }),
  ]);

  let pfoResults = [...pageSettled, ...countrySettled];

  // If primary ProxyFreeOnly endpoint failed completely, try secondary /api/data/vpn-list endpoint
  if (pfoResults.every((r) => r.status !== 'fulfilled')) {
    try {
      const fallbackRows = await fetchProxyFreeOnlyFallback();
      if (fallbackRows.length > 0) {
        pfoResults = [{ status: 'fulfilled', value: fallbackRows }];
      }
    } catch (err) {
      errors.push(`ProxyFreeOnly fallback failed: ${err.message}`);
    }
  }

  const byIp = new Map();

  for (const res of pfoResults) {
    if (res.status !== 'fulfilled') {
      errors.push(`ProxyFreeOnly page failed: ${res.reason?.message || res.reason}`);
      continue;
    }
    for (const item of res.value) {
      const ip = String(item.__0 || '').trim();
      if (!isValidIPv4(ip)) continue;

      const vg = vgMap.get(ip);
      const cc = String(item.__4 || vg?.countryCode || 'XX').toUpperCase();
      const pingVal = item.__2 === '-' || item.__2 == null ? null : Number(item.__2);
      const scoreVal = Number(item.__1) || 0;
      const speedVal = Number(item.__3) || 0;
      const uptimeVal = Number(item.__5) || 0;

      const existing = byIp.get(ip);
      if (existing && existing.score >= scoreVal) continue;

      byIp.set(ip, {
        id: ip,
        hostname: String(item.vpn_servers || vg?.hostname || `vpn-${ip}`).trim(),
        ip,
        score: scoreVal,
        ping: Number.isFinite(pingVal) ? pingVal : vg?.ping ?? null,
        speedBps: speedVal || vg?.speedBps || 0,
        countryCode: cc,
        countryLong: vg?.countryLong || getCountryName(cc),
        uptime: uptimeVal || vg?.uptime || 0,
        sessions: vg?.sessions ?? null,
        operator: vg?.operator || 'ProxyFreeOnly / SoftEther Relay',
        logType: vg?.logType || '2weeks',
        port: vg?.port || 443,
        proto: vg?.proto || 'tcp',
        cipher: vg?.cipher || 'AES-128-CBC',
        rawOvpn: vg?.rawOvpn || null,
        hasVerifiedConfig: Boolean(vg?.rawOvpn),
        source: vg ? 'ProxyFreeOnly + Verified' : 'ProxyFreeOnly',
        reachable: null,
        liveLatencyMs: null,
        detectedPort: vg?.port || null,
      });
    }
  }

  if (includeVpnGateExtras) {
    for (const [ip, vg] of vgMap.entries()) {
      if (byIp.has(ip)) continue;
      byIp.set(ip, {
        id: ip,
        hostname: vg.hostname,
        ip,
        score: vg.score,
        ping: vg.ping,
        speedBps: vg.speedBps,
        countryCode: vg.countryCode,
        countryLong: vg.countryLong,
        uptime: vg.uptime,
        sessions: vg.sessions,
        operator: vg.operator,
        logType: vg.logType,
        port: vg.port,
        proto: vg.proto,
        cipher: vg.cipher,
        rawOvpn: vg.rawOvpn,
        hasVerifiedConfig: true,
        source: 'VPNGate Live',
        reachable: null,
        liveLatencyMs: null,
        detectedPort: vg.port,
      });
    }
  }

  let feedMode = 'live';
  let servers = Array.from(byIp.values()).sort((a, b) => b.score - a.score);

  if (servers.length > 0) {
    saveServerCache(userDataDir, servers);
  } else {
    const cached = loadServerCache(userDataDir);
    if (cached) {
      servers = cached.servers.map((s) => ({ ...s, source: `${s.source} (Cached)` }));
      feedMode = 'cache';
    } else {
      servers = seedServers.map((s) => ({ ...s }));
      feedMode = 'seed';
    }
  }

  // Merge user-imported custom .ovpn profiles at the top
  const custom = loadCustomServers(userDataDir);
  if (custom.length > 0) {
    servers = [...custom, ...servers];
  }

  return {
    servers,
    stats: {
      total: servers.length,
      proxyFreeOnlyCount: servers.filter((s) => s.source.startsWith('ProxyFreeOnly')).length,
      verifiedConfigCount: servers.filter((s) => s.hasVerifiedConfig).length,
      customCount: custom.length,
      countries: new Set(servers.map((s) => s.countryCode)).size,
      feedMode,
      fetchedAt: new Date().toISOString(),
      errors,
    },
  };
}

function tcpConnectProbe(ip, port, timeoutMs = 1500) {
  return new Promise((resolve) => {
    const start = Date.now();
    const socket = new net.Socket();
    let settled = false;

    const done = (ok) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(ok ? { ok: true, port, latencyMs: Math.max(1, Date.now() - start) } : { ok: false, port });
    };

    socket.setTimeout(timeoutMs);
    socket.once('connect', () => done(true));
    socket.once('timeout', () => done(false));
    socket.once('error', () => done(false));
    socket.connect(port, ip);
  });
}

async function probeServer(server, timeoutMs = 1500) {
  if (!isValidIPv4(server.ip)) {
    return { ip: server.ip, reachable: false, liveLatencyMs: null, detectedPort: null };
  }

  const portsToTry =
    server.hasVerifiedConfig && server.proto === 'tcp'
      ? [server.port]
      : Array.from(new Set([995, 1195, server.port || 443, 443, 992, 1194]));

  const results = await Promise.all(portsToTry.map((p) => tcpConnectProbe(server.ip, p, timeoutMs)));
  const hit = results.find((r) => r.ok);

  if (hit) {
    return {
      ip: server.ip,
      reachable: true,
      liveLatencyMs: hit.latencyMs,
      detectedPort: hit.port,
      detectedProto: 'tcp',
    };
  }

  if (server.hasVerifiedConfig && server.proto === 'udp') {
    return {
      ip: server.ip,
      reachable: true,
      liveLatencyMs: server.ping ?? null,
      detectedPort: server.port,
      detectedProto: 'udp',
    };
  }

  return {
    ip: server.ip,
    reachable: false,
    liveLatencyMs: null,
    detectedPort: null,
  };
}

async function probeServersBatch(servers, { concurrency = 24, timeoutMs = 1500, onProgress } = {}) {
  const results = new Map();
  let index = 0;
  let completed = 0;

  async function worker() {
    while (index < servers.length) {
      const current = servers[index++];
      const res = await probeServer(current, timeoutMs);
      results.set(current.ip, res);
      completed++;
      if (onProgress && (completed % 10 === 0 || completed === servers.length)) {
        onProgress({ completed, total: servers.length, latest: res });
      }
    }
  }

  const workers = Array.from({ length: Math.min(concurrency, servers.length || 1) }, () => worker());
  await Promise.all(workers);
  return results;
}

function resolveRawOvpnForServer(server, probeResult = null) {
  if (server.rawOvpn) {
    return server.rawOvpn;
  }
  const port = probeResult?.detectedPort || server.detectedPort || server.port || 443;
  const proto = probeResult?.detectedProto || server.proto || 'tcp';
  return buildSynthesizedOvpn({ ip: server.ip, port, proto });
}

module.exports = {
  fetchAllServers,
  probeServer,
  probeServersBatch,
  resolveRawOvpnForServer,
  getCountryName,
  saveCustomServer,
  removeCustomServer,
};
