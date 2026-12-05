const { VPNGATE_CA, VPNGATE_CERT, VPNGATE_KEY } = require('./vpngateTemplate');

const ALLOWED_DIRECTIVES = new Set([
  'client',
  'dev',
  'dev-type',
  'proto',
  'remote',
  'resolv-retry',
  'nobind',
  'persist-key',
  'persist-tun',
  'cipher',
  'data-ciphers',
  'data-ciphers-fallback',
  'auth',
  'verb',
  'remote-cert-tls',
  'comp-lzo',
  'compress',
  'keepalive',
  'ping',
  'ping-restart',
  'tun-mtu',
  'mssfix',
  'auth-user-pass',
  'reneg-sec',
  'sndbuf',
  'rcvbuf',
  'fast-io',
  'verify-x509-name',
  'tls-client',
  'key-direction',
]);

const BLOCKED_DIRECTIVES = new Set([
  'script-security',
  'up',
  'down',
  'route-up',
  'route-pre-down',
  'ipchange',
  'client-connect',
  'client-disconnect',
  'learn-address',
  'plugin',
  'setenv',
  'setenv-safe',
  'management',
  'tls-verify',
  'auth-user-pass-verify',
  'crl-verify',
  'chroot',
  'user',
  'group',
  'log',
  'log-append',
  'status',
  'writepid',
  'askpass',
  'cd',
]);

const DNS_PRESETS = {
  cloudflare: { label: 'Cloudflare (1.1.1.1)', servers: ['1.1.1.1', '1.0.0.1'] },
  cloudflare_sec: { label: 'Cloudflare Malware Block (1.1.1.2)', servers: ['1.1.1.2', '1.0.0.2'] },
  quad9: { label: 'Quad9 Security (9.9.9.9)', servers: ['9.9.9.9', '149.112.112.112'] },
  adguard: { label: 'AdGuard AdBlock DNS (94.140.14.14)', servers: ['94.140.14.14', '94.140.15.15'] },
  controld_ads: { label: 'Control D AdBlock DNS (76.76.2.2)', servers: ['76.76.2.2', '76.76.10.2'] },
  mullvad_ads: { label: 'Mullvad AdBlock DNS (194.242.2.3)', servers: ['194.242.2.3', '194.242.2.2'] },
  server: { label: 'VPN Server Push DNS', servers: [] },
};

function isValidIPv4(ip) {
  if (typeof ip !== 'string') return false;
  const trimmed = ip.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    const n = Number(part);
    if (n < 0 || n > 255) return false;
  }
  const first = Number(parts[0]);
  const second = Number(parts[1]);
  // Reject unspecified, loopback, link-local, multicast, reserved
  if (first === 0 || first === 127 || first >= 224) return false;
  if (first === 169 && second === 254) return false;
  return true;
}

function isValidPort(port) {
  const n = Number(port);
  return Number.isInteger(n) && n >= 1 && n <= 65535;
}

function validatePemBlock(tag, bodyLines) {
  const body = bodyLines.join('\n').trim();
  if (!body) return false;
  const hasBegin = /-----BEGIN [A-Z0-9 ]+-----/.test(body);
  const hasEnd = /-----END [A-Z0-9 ]+-----/.test(body);
  if (tag === 'ca' || tag === 'cert' || tag === 'key') {
    return hasBegin && hasEnd;
  }
  return body.length > 0;
}

/**
 * Parses, validates, and hardens an OpenVPN configuration file so untrusted
 * server feeds cannot execute shell commands or weaken tunnel security.
 */
function sanitizeOvpnConfig(rawOvpn, options = {}) {
  if (typeof rawOvpn !== 'string' || !rawOvpn.trim()) {
    throw new Error('Empty OpenVPN configuration');
  }

  const {
    dnsMode = 'cloudflare_sec',
    blockOutsideDns = true,
    blockIpv6 = true,
    useWintun = false,
    windowsDriver = null,
    authUserPassFile = null,
    platform = process.platform,
    overridePort = null,
    overrideProto = null,
  } = options;

  const lines = rawOvpn.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  const safeLines = [];
  const strippedDirectives = [];
  const allowedInlineTags = new Set(['ca', 'cert', 'key', 'tls-auth', 'tls-crypt']);

  let activeTag = null;
  let tagBuffer = [];
  let remoteIp = null;
  let remotePort = null;
  let proto = 'tcp';
  let cipher = 'AES-128-CBC';
  let hasCa = false;

  for (const rawLine of lines) {
    const line = rawLine.trim();

    if (activeTag) {
      if (line === `</${activeTag}>`) {
        if (!validatePemBlock(activeTag, tagBuffer)) {
          throw new Error(`Invalid PEM/key block inside <${activeTag}>`);
        }
        if (activeTag === 'ca') hasCa = true;
        safeLines.push(`<${activeTag}>`);
        safeLines.push(...tagBuffer);
        safeLines.push(`</${activeTag}>`);
        activeTag = null;
        tagBuffer = [];
      } else {
        tagBuffer.push(rawLine.trimEnd());
      }
      continue;
    }

    if (!line || line.startsWith('#') || line.startsWith(';')) continue;

    const openTagMatch = line.match(/^<([a-z-]+)>$/i);
    if (openTagMatch) {
      const tag = openTagMatch[1].toLowerCase();
      if (!allowedInlineTags.has(tag)) {
        throw new Error(`Disallowed inline block <${tag}>`);
      }
      activeTag = tag;
      tagBuffer = [];
      continue;
    }

    const tokens = line.split(/\s+/);
    const directive = tokens[0].toLowerCase();

    if (BLOCKED_DIRECTIVES.has(directive)) {
      strippedDirectives.push(directive);
      continue;
    }

    if (!ALLOWED_DIRECTIVES.has(directive)) {
      strippedDirectives.push(directive);
      continue;
    }

    if (directive === 'cipher' && tokens[1] && tokens[1].toLowerCase() === 'none') {
      throw new Error('Rejected insecure null cipher configuration');
    }
    if (directive === 'auth' && tokens[1] && tokens[1].toLowerCase() === 'none') {
      throw new Error('Rejected insecure null auth configuration');
    }

    if (directive === 'remote') {
      const ip = tokens[1];
      const port = overridePort || tokens[2] || '443';
      if (!isValidIPv4(ip)) {
        throw new Error(`Rejected invalid or private remote IP: ${ip}`);
      }
      if (!isValidPort(port)) {
        throw new Error(`Rejected invalid remote port: ${port}`);
      }
      remoteIp = ip;
      remotePort = Number(port);
      safeLines.push(`remote ${remoteIp} ${remotePort}`);
      continue;
    }

    if (directive === 'proto') {
      const p = (overrideProto || tokens[1] || 'tcp').toLowerCase();
      if (p !== 'tcp' && p !== 'udp' && p !== 'tcp-client' && p !== 'udp4' && p !== 'tcp4') {
        throw new Error(`Unsupported protocol: ${p}`);
      }
      proto = p.startsWith('udp') ? 'udp' : 'tcp';
      safeLines.push(`proto ${proto}`);
      continue;
    }

    if (directive === 'cipher') {
      cipher = tokens[1] || 'AES-128-CBC';
      safeLines.push(`cipher ${cipher}`);
      continue;
    }

    if (directive === 'data-ciphers') {
      // Ensure modern AEAD ciphers + fallback compatibility
      const list = tokens.slice(1).join(' ');
      if (list.toLowerCase().includes('none')) {
        throw new Error('Rejected null data-cipher');
      }
      safeLines.push(`data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:${cipher}`);
      continue;
    }

    // Force non-interactive resolv-retry / timeout safety later
    if (directive === 'resolv-retry') {
      safeLines.push('resolv-retry 10');
      continue;
    }

    if (directive === 'auth-user-pass') {
      // If we manage credentials via authUserPassFile, skip raw directive to avoid duplicate/missing file
      if (authUserPassFile) continue;
      // Do not allow untrusted external file paths inside untrusted configs
      if (tokens.length > 1) {
        strippedDirectives.push('auth-user-pass <path>');
        continue;
      }
      safeLines.push('auth-user-pass');
      continue;
    }

    safeLines.push(line);
  }

  if (activeTag) {
    throw new Error(`Unclosed <${activeTag}> block in OpenVPN config`);
  }
  if (!remoteIp || !remotePort) {
    throw new Error('OpenVPN config missing valid remote endpoint');
  }
  if (!hasCa) {
    throw new Error('OpenVPN config missing <ca> certificate');
  }

  // Ensure data-ciphers is always present for OpenVPN 2.5+
  if (!safeLines.some((l) => l.startsWith('data-ciphers '))) {
    safeLines.unshift(`data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:${cipher}`);
  }

  // Append AegisVPN mandatory security hardening directives
  const hardeningLines = [
    '',
    '# --- AegisVPN Security Hardening ---',
    'script-security 0',
    'auth-nocache',
    'connect-timeout 12',
    'connect-retry-max 2',
  ];

  if (!safeLines.some((l) => l.startsWith('redirect-gateway '))) {
    hardeningLines.push('redirect-gateway def1 bypass-dhcp');
  }

  if (!safeLines.some((l) => l.startsWith('remote-cert-tls '))) {
    hardeningLines.push('remote-cert-tls server');
  }

  if (authUserPassFile) {
    const escapedAuth = String(authUserPassFile).replace(/\\/g, '/').replace(/"/g, '');
    hardeningLines.push(`auth-user-pass "${escapedAuth}"`);
  }

  if (platform === 'win32') {
    const drv = windowsDriver || (useWintun ? 'wintun' : 'tap-windows6');
    if (drv === 'wintun') {
      hardeningLines.push('windows-driver wintun');
    } else if (drv === 'tap-windows6') {
      hardeningLines.push('windows-driver tap-windows6');
    }
  }
  if (platform === 'win32' && blockOutsideDns) {
    hardeningLines.push('block-outside-dns');
  }
  if (blockIpv6) {
    hardeningLines.push('block-ipv6');
    hardeningLines.push('pull-filter ignore "route-ipv6"');
    hardeningLines.push('pull-filter ignore "ifconfig-ipv6"');
  }

  const preset = DNS_PRESETS[dnsMode] || DNS_PRESETS.cloudflare_sec;
  if (preset.servers.length > 0) {
    hardeningLines.push('pull-filter ignore "dhcp-option DNS"');
    for (const dnsIp of preset.servers) {
      hardeningLines.push(`dhcp-option DNS ${dnsIp}`);
    }
  }

  return {
    config: [...safeLines, ...hardeningLines].join('\n') + '\n',
    meta: {
      remoteIp,
      remotePort,
      proto,
      cipher,
      strippedCount: strippedDirectives.length,
      strippedDirectives,
    },
  };
}

function buildSynthesizedOvpn({ ip, port = 443, proto = 'tcp' }) {
  if (!isValidIPv4(ip)) throw new Error(`Invalid IPv4 address: ${ip}`);
  if (!isValidPort(port)) throw new Error(`Invalid port: ${port}`);
  const safeProto = proto === 'udp' ? 'udp' : 'tcp';

  return [
    'client',
    'dev tun',
    `proto ${safeProto}`,
    `remote ${ip} ${port}`,
    'resolv-retry 10',
    'nobind',
    'persist-key',
    'persist-tun',
    'cipher AES-128-CBC',
    'auth SHA1',
    'verb 3',
    '<ca>',
    VPNGATE_CA,
    '</ca>',
    '<cert>',
    VPNGATE_CERT,
    '</cert>',
    '<key>',
    VPNGATE_KEY,
    '</key>',
  ].join('\n');
}

function extractOvpnMeta(rawOvpn) {
  const protoMatch = rawOvpn.match(/^proto\s+(\S+)/m);
  const remoteMatch = rawOvpn.match(/^remote\s+(\S+)\s+(\d+)/m);
  const cipherMatch = rawOvpn.match(/^cipher\s+(\S+)/m);
  return {
    proto: protoMatch ? (protoMatch[1].toLowerCase().startsWith('udp') ? 'udp' : 'tcp') : 'tcp',
    port: remoteMatch ? Number(remoteMatch[2]) : 443,
    cipher: cipherMatch ? cipherMatch[1] : 'AES-128-CBC',
  };
}

module.exports = {
  DNS_PRESETS,
  isValidIPv4,
  isValidPort,
  sanitizeOvpnConfig,
  buildSynthesizedOvpn,
  extractOvpnMeta,
};
