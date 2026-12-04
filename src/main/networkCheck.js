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
  // Primary: ipwho.is (rich geo/ISP/ASN, free, no key)
  try {
    const res = await fetch('https://ipwho.is/', {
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

async function runSecurityDiagnostics() {
  const [ipResult, adapters] = await Promise.all([
    getPublicIpInfo().catch((err) => ({ error: err.message })),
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
