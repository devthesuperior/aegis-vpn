const { execFile } = require('child_process');
const fs = require('fs');
const dns = require('dns').promises;

function fetchDnsAdapters() {
  if (process.platform === 'linux') {
    return new Promise((resolve) => {
      try {
        const resolv = fs.readFileSync('/etc/resolv.conf', 'utf-8');
        const servers = resolv
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l.startsWith('nameserver '))
          .map((l) => l.split(/\s+/)[1])
          .filter(Boolean);
        resolve(servers.length > 0 ? [{ adapter: '/etc/resolv.conf', servers }] : []);
      } catch {
        resolve([]);
      }
    });
  }
  if (process.platform !== 'win32') {
    return Promise.resolve([]);
  }
  return new Promise((resolve) => {
    execFile(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        'Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses.Count -gt 0 } | Select-Object InterfaceAlias, ServerAddresses | ConvertTo-Json -Compress',
      ],
      { timeout: 6000, windowsHide: true },
      (err, stdout) => {
        if (err || !stdout) return resolve([]);
        try {
          const parsed = JSON.parse(stdout.trim());
          const arr = Array.isArray(parsed) ? parsed : [parsed];
          resolve(
            arr.map((x) => ({
              adapter: x.InterfaceAlias,
              servers: Array.isArray(x.ServerAddresses) ? x.ServerAddresses : [x.ServerAddresses],
            }))
          );
        } catch {
          resolve([]);
        }
      }
    );
  });
}

async function getPublicIpInfo() {
  // Resolve public IPv4 first so dual-stack/VPN connections show the tunnel IPv4 cleanly
  let ipv4 = null;
  try {
    const r4 = await fetch('https://api4.ipify.org?format=json', {
      signal: AbortSignal.timeout(5000),
    });
    if (r4.ok) {
      const d4 = await r4.json();
      if (d4?.ip) ipv4 = d4.ip;
    }
  } catch {
    // fallback to dual-stack resolver below
  }

  // Primary geo/ISP lookup (explicitly query resolved IPv4 when available)
  try {
    const url = ipv4 ? `https://ipwho.is/${encodeURIComponent(ipv4)}` : 'https://ipwho.is/';
    const res = await fetch(url, {
      headers: { 'User-Agent': 'AegisVPN/1.0' },
      signal: AbortSignal.timeout(7000),
    });
    if (res.ok) {
      const data = await res.json();
      if (data && data.success !== false && data.ip) {
        return {
          ip: data.ip,
          country: data.country || 'Unknown',
          countryCode: data.country_code || 'XX',
          city: data.city || '',
          isp: data.connection?.isp || data.connection?.org || 'Unknown ISP',
          asn: data.connection?.asn ? `AS${data.connection.asn}` : '',
          checkedAt: new Date().toISOString(),
        };
      }
    }
  } catch {
    // fallback below
  }

  if (ipv4) {
    return {
      ip: ipv4,
      country: 'Unknown',
      countryCode: 'XX',
      city: '',
      isp: 'Resolved via IPv4',
      asn: '',
      checkedAt: new Date().toISOString(),
    };
  }

  // Fallback: ipapi.co
  try {
    const res = await fetch('https://ipapi.co/json/', {
      headers: { 'User-Agent': 'AegisVPN/1.0' },
      signal: AbortSignal.timeout(7000),
    });
    if (res.ok) {
      const data = await res.json();
      if (data && data.ip) {
        return {
          ip: data.ip,
          country: data.country_name || 'Unknown',
          countryCode: data.country_code || 'XX',
          city: data.city || '',
          isp: data.org || 'Unknown ISP',
          asn: data.asn || '',
          checkedAt: new Date().toISOString(),
        };
      }
    }
  } catch {
    // fallback below
  }

  // Minimal fallback: ipify
  const res = await fetch('https://api.ipify.org?format=json', {
    signal: AbortSignal.timeout(6000),
  });
  const data = await res.json();
  return {
    ip: data.ip,
    country: 'Unknown',
    countryCode: 'XX',
    city: '',
    isp: 'Unknown ISP',
    asn: '',
    checkedAt: new Date().toISOString(),
  };
}

async function checkIpv6Exposure() {
  try {
    const res = await fetch('https://api6.ipify.org?format=json', {
      signal: AbortSignal.timeout(2500),
    });
    if (res.ok) {
      const data = await res.json();
      if (data?.ip && data.ip.includes(':')) {
        return { exposed: true, ipv6: data.ip };
      }
    }
  } catch {
    // Blocked or no IPv6 connectivity
  }
  return { exposed: false, ipv6: null };
}

async function runSecurityDiagnostics() {
  const [ipResult, ipv6Result, adapters] = await Promise.all([
    getPublicIpInfo().catch((err) => ({ error: err.message })),
    checkIpv6Exposure(),
    fetchDnsAdapters(),
  ]);

  let dnsResolveOk = false;
  let dnsLatencyMs = null;
  const start = Date.now();
  try {
    await dns.resolve4('cloudflare.com');
    dnsResolveOk = true;
    dnsLatencyMs = Date.now() - start;
  } catch {
    dnsResolveOk = false;
  }

  return {
    publicIp: ipResult,
    ipv6: ipv6Result,
    dnsAdapters: adapters,
    nodeDnsServers: dns.getServers(),
    dnsResolveOk,
    dnsLatencyMs,
    checkedAt: new Date().toISOString(),
  };
}

module.exports = {
  getPublicIpInfo,
  runSecurityDiagnostics,
};
