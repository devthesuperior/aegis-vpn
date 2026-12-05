const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');
const { checkAdminPrivileges } = require('./securityManager');

const BLOCK_START = '# >>> AEGISVPN ADBLOCK START';
const BLOCK_END = '# <<< AEGISVPN ADBLOCK END';

const FILTER_FEEDS = [
  'https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext',
  'https://adaway.org/hosts.txt',
  'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',
];

const SAFE_ALLOWLIST = new Set([
  'localhost',
  'localhost.localdomain',
  'broadcasthost',
  'local',
  'youtube.com',
  'www.youtube.com',
  'm.youtube.com',
  'youtu.be',
  'i.ytimg.com',
  's.ytimg.com',
  'yt3.ggpht.com',
  'youtubei.googleapis.com',
  'www.googleapis.com',
  'github.com',
  'api.github.com',
  'proxyfreeonly.com',
  'www.vpngate.net',
  'vpngate.net',
  'ipwho.is',
  'api4.ipify.org',
  'api6.ipify.org',
  'cloudflare.com',
]);

// Curated Web + YouTube ad-network, VAST/IMA, popup, and telemetry domains
const CORE_AD_DOMAINS = [
  // YouTube & Google Ads / Telemetry / IMA SDK
  'ads.youtube.com',
  'adservice.google.com',
  'adservice.google.co.in',
  'adservice.google.co.uk',
  'pagead2.googlesyndication.com',
  'tpc.googlesyndication.com',
  'partner.googleadservices.com',
  'www.googleadservices.com',
  'googleadservices.com',
  'imasdk.googleapis.com',
  'googleads.g.doubleclick.net',
  'pubads.g.doubleclick.net',
  'securepubads.g.doubleclick.net',
  'stats.g.doubleclick.net',
  'ad.doubleclick.net',
  'static.doubleclick.net',
  'cm.g.doubleclick.net',
  'm.doubleclick.net',
  'mediavisor.doubleclick.net',
  'doubleclick.net',
  's0.2mdn.net',
  's1.2mdn.net',
  'www.googletagmanager.com',
  'www.google-analytics.com',
  'ssl.google-analytics.com',
  'analytics.google.com',
  'ade.googlesyndication.com',
  'adclick.g.doubleclick.net',
  'googleads4.g.doubleclick.net',
  'fundingchoicesmessages.google.com',
  'beacons.gvt2.com',
  'beacons2.gvt2.com',
  'beacons3.gvt2.com',
  'beacons4.gvt2.com',
  'beacons5.gvt2.com',
  // Prevent browsers (Chrome/Edge/Firefox) from bypassing VPN DNS/hosts via built-in DoH
  'dns.google',
  'dns.google.com',
  'cloudflare-dns.com',
  'chrome.cloudflare-dns.com',
  'mozilla.cloudflare-dns.com',
  'dns.quad9.net',
  'doh.opendns.com',
  'dns.nextdns.io',
  // Major Web Ad & Popup Networks / Trackers
  'amazon-adsystem.com',
  'aax.amazon-adsystem.com',
  'criteo.com',
  'bidswitch.net',
  'adnxs.com',
  'ib.adnxs.com',
  'pubmatic.com',
  'ads.pubmatic.com',
  'rubiconproject.com',
  'fastlane.rubiconproject.com',
  'openx.net',
  'casalemedia.com',
  'indexww.com',
  'adsrvr.org',
  'taboola.com',
  'cdn.taboola.com',
  'trc.taboola.com',
  'outbrain.com',
  'widgets.outbrain.com',
  'mgid.com',
  'jsc.mgid.com',
  'revcontent.com',
  'media.net',
  'contextual.media.net',
  'scorecardresearch.com',
  'sb.scorecardresearch.com',
  'moatads.com',
  'z.moatads.com',
  'quantserve.com',
  'pixel.quantserve.com',
  'popads.net',
  'c1.popads.net',
  'popcash.net',
  'propellerads.com',
  'adsterra.com',
  'exoclick.com',
  'a.exoclick.com',
  'trafficjunky.net',
  'smartadserver.com',
  'advertising.com',
  'adform.net',
  'track.adform.net',
  'teads.tv',
  'a.teads.tv',
  'sharethrough.com',
  'triplelift.com',
  'yieldmo.com',
  '33across.com',
  'exponential.com',
  'spotxchange.com',
  'springserve.com',
  'innovid.com',
  'flashtalking.com',
  'sizmek.com',
  'hotjar.com',
  'static.hotjar.com',
  'mouseflow.com',
  'clarity.ms',
  'mc.yandex.ru',
  'an.yandex.ru',
  'ads.tiktok.com',
  'analytics.tiktok.com',
  'ads-api.twitter.com',
  'static.ads-twitter.com',
  'an.facebook.com',
  'pixel.facebook.com',
  'ads.linkedin.com',
  'px.ads.linkedin.com',
  'ads.pinterest.com',
  'ct.pinterest.com',
  'app-measurement.com',
  'firebaselogging.googleapis.com',
  'crashlyticsreports-pa.googleapis.com',
  'bugsnag.com',
  'sentry.io',
  'branch.io',
  'app.link',
  'adjust.com',
  'appsflyer.com',
];

const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

function getHostsPath() {
  if (process.platform === 'win32') {
    const winDir = process.env.SystemRoot || 'C:\\Windows';
    return path.join(winDir, 'System32', 'drivers', 'etc', 'hosts');
  }
  return '/etc/hosts';
}

function getCacheFile(userDataDir) {
  return path.join(userDataDir, 'adblock-domains.json');
}

function isValidBlockDomain(domain) {
  if (!domain || typeof domain !== 'string') return false;
  const d = domain.trim().toLowerCase();
  if (d.length > 253 || !DOMAIN_RE.test(d)) return false;
  if (SAFE_ALLOWLIST.has(d)) return false;
  // Never block root CDNs required for normal YouTube video playback
  if (d === 'googlevideo.com' || d.endsWith('.googlevideo.com') || d === 'ytimg.com') {
    return false;
  }
  return true;
}

function parseHostsText(text) {
  const out = [];
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.split('#')[0].trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    const candidate = parts.length >= 2 ? parts[1] : parts[0];
    if (isValidBlockDomain(candidate)) {
      out.push(candidate.toLowerCase());
    }
  }
  return out;
}

function loadCachedBlocklist(userDataDir) {
  const cachePath = getCacheFile(userDataDir);
  if (fs.existsSync(cachePath)) {
    try {
      const data = JSON.parse(fs.readFileSync(cachePath, 'utf-8'));
      if (Array.isArray(data?.domains) && data.domains.length > 0) {
        return {
          domains: data.domains.filter(isValidBlockDomain),
          updatedAt: data.updatedAt || null,
          source: 'cached',
        };
      }
    } catch {
      // fall through to core list
    }
  }
  return {
    domains: CORE_AD_DOMAINS.filter(isValidBlockDomain),
    updatedAt: null,
    source: 'built-in',
  };
}

async function refreshBlocklist(userDataDir) {
  const domainSet = new Set(CORE_AD_DOMAINS.filter(isValidBlockDomain));
  let fetchedFeeds = 0;

  const results = await Promise.allSettled(
    FILTER_FEEDS.map(async (url) => {
      const res = await fetch(url, {
        headers: { 'User-Agent': 'AegisVPN/1.7' },
        signal: AbortSignal.timeout(15000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return res.text();
    })
  );

  for (const r of results) {
    if (r.status === 'fulfilled') {
      fetchedFeeds++;
      for (const d of parseHostsText(r.value)) {
        domainSet.add(d);
        if (domainSet.size >= 20000) break;
      }
    }
  }

  const domains = Array.from(domainSet);
  const updatedAt = new Date().toISOString();
  fs.mkdirSync(userDataDir, { recursive: true });
  fs.writeFileSync(
    getCacheFile(userDataDir),
    JSON.stringify({ updatedAt, fetchedFeeds, domains }),
    'utf-8'
  );

  return { count: domains.length, fetchedFeeds, updatedAt };
}

function flushDnsCache() {
  return new Promise((resolve) => {
    if (process.platform === 'win32') {
      execFile('ipconfig', ['/flushdns'], { timeout: 6000, windowsHide: true }, () => resolve());
    } else if (process.platform === 'linux') {
      execFile('resolvectl', ['flush-caches'], { timeout: 5000 }, () => resolve());
    } else {
      resolve();
    }
  });
}

function stripAegisBlockFromHosts(content) {
  const lines = content.replace(/\r\n/g, '\n').split('\n');
  const out = [];
  let skipping = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed === BLOCK_START) {
      skipping = true;
      continue;
    }
    if (trimmed === BLOCK_END) {
      skipping = false;
      continue;
    }
    if (!skipping) out.push(line);
  }
  while (out.length > 0 && out[out.length - 1].trim() === '') {
    out.pop();
  }
  return out.join('\n');
}

function isHostsAdBlockActive() {
  try {
    const hostsPath = getHostsPath();
    if (!fs.existsSync(hostsPath)) return false;
    const text = fs.readFileSync(hostsPath, 'utf-8');
    return text.includes(BLOCK_START);
  } catch {
    return false;
  }
}

async function enableHostsAdBlock(userDataDir) {
  const isAdmin = await checkAdminPrivileges();
  if (!isAdmin) {
    throw new Error('Administrator/root privileges are required to apply the OS Ad Blocker.');
  }

  let { domains } = loadCachedBlocklist(userDataDir);
  if (domains.length <= CORE_AD_DOMAINS.length) {
    // Try refreshing once in the background/inline if only built-in core list is cached
    try {
      await refreshBlocklist(userDataDir);
      ({ domains } = loadCachedBlocklist(userDataDir));
    } catch {
      // keep built-in core domains if offline
    }
  }

  const hostsPath = getHostsPath();
  const existing = fs.existsSync(hostsPath) ? fs.readFileSync(hostsPath, 'utf-8') : '';
  const cleaned = stripAegisBlockFromHosts(existing);
  const blockLines = [
    BLOCK_START,
    `# AegisVPN Web & YouTube Ad/Tracker Shield (${domains.length} domains)`,
    ...domains.map((d) => `0.0.0.0 ${d}`),
    BLOCK_END,
  ];
  const eol = process.platform === 'win32' ? '\r\n' : '\n';
  const nextContent = (cleaned ? `${cleaned}\n\n` : '') + blockLines.join('\n') + '\n';
  fs.writeFileSync(hostsPath, nextContent.replace(/\n/g, eol), 'utf-8');
  await flushDnsCache();

  return { active: true, domainCount: domains.length };
}

async function disableHostsAdBlock(quiet = false) {
  const hostsPath = getHostsPath();
  if (!fs.existsSync(hostsPath)) return { active: false };
  const existing = fs.readFileSync(hostsPath, 'utf-8');
  if (!existing.includes(BLOCK_START)) return { active: false };

  const isAdmin = await checkAdminPrivileges();
  if (!isAdmin) {
    if (quiet) return { active: true };
    throw new Error('Administrator/root privileges are required to remove OS Ad Blocker rules.');
  }

  const cleaned = stripAegisBlockFromHosts(existing);
  const eol = process.platform === 'win32' ? '\r\n' : '\n';
  fs.writeFileSync(hostsPath, (cleaned ? cleaned + '\n' : '').replace(/\n/g, eol), 'utf-8');
  await flushDnsCache();
  return { active: false };
}

function getAdBlockStatus(userDataDir) {
  const cached = loadCachedBlocklist(userDataDir);
  return {
    active: isHostsAdBlockActive(),
    domainCount: cached.domains.length,
    updatedAt: cached.updatedAt,
    source: cached.source,
  };
}

module.exports = {
  CORE_AD_DOMAINS,
  isValidBlockDomain,
  parseHostsText,
  refreshBlocklist,
  enableHostsAdBlock,
  disableHostsAdBlock,
  getAdBlockStatus,
};
