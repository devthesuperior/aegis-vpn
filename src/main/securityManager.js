const { execFile, spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const { isValidIPv4, isValidPort } = require('./ovpnSanitizer');

const KILLSWITCH_GROUP = 'AegisVPN_KillSwitch';
const IPV6BLOCK_GROUP = 'AegisVPN_IPv6Block';
const LINUX_CHAIN = 'AEGISVPN_KS';
const LINUX_V6_CHAIN = 'AEGISVPN_V6';

function runExecFile(cmd, args, timeoutMs = 15000) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: timeoutMs, windowsHide: true }, (err, stdout, stderr) => {
      resolve({
        ok: !err,
        code: err ? err.code : 0,
        stdout: (stdout || '').trim(),
        stderr: (stderr || '').trim(),
      });
    });
  });
}

function runPowerShell(script, timeoutMs = 15000) {
  return runExecFile(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script],
    timeoutMs
  );
}

async function checkAdminPrivileges() {
  if (process.platform !== 'win32') {
    return typeof process.getuid === 'function' ? process.getuid() === 0 : false;
  }
  const res = await runExecFile('net', ['session'], 5000);
  return res.ok;
}

function relaunchAsAdmin(app) {
  return new Promise((resolve) => {
    const isPackaged = app.isPackaged;
    const exePath = process.env.PORTABLE_EXECUTABLE_FILE || process.execPath;

    if (process.platform === 'linux') {
      const args = [];
      if (process.env.DISPLAY) args.push(`DISPLAY=${process.env.DISPLAY}`);
      if (process.env.XAUTHORITY) args.push(`XAUTHORITY=${process.env.XAUTHORITY}`);
      if (process.env.WAYLAND_DISPLAY) args.push(`WAYLAND_DISPLAY=${process.env.WAYLAND_DISPLAY}`);
      const cmdArgs = ['env', ...args, exePath];
      if (!isPackaged) {
        cmdArgs.push(path.resolve(app.getAppPath()));
      }
      const child = spawn('pkexec', cmdArgs, { detached: true, stdio: 'ignore' });
      child.unref();
      return resolve(true);
    }

    const argList =
      isPackaged || process.env.PORTABLE_EXECUTABLE_FILE
        ? ''
        : ` -ArgumentList '${path.resolve(app.getAppPath()).replace(/'/g, "''")}'`;
    const psCmd =
      `$p = Start-Process -FilePath '${exePath.replace(/'/g, "''")}'${argList} -Verb RunAs -PassThru; ` +
      `if ($p) { Write-Output $p.Id }`;

    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', psCmd],
      { timeout: 30000, windowsHide: true },
      (err, stdout) => {
        if (err || !stdout || !stdout.trim()) {
          return resolve(false);
        }
        resolve(true);
      }
    );
  });
}

function getKillSwitchStatePath(userDataDir) {
  return path.join(userDataDir, 'killswitch-state.json');
}

async function getKillSwitchStatus(userDataDir) {
  const statePath = getKillSwitchStatePath(userDataDir);
  let saved = null;
  try {
    if (fs.existsSync(statePath)) {
      saved = JSON.parse(fs.readFileSync(statePath, 'utf-8'));
    }
  } catch {
    saved = null;
  }

  if (process.platform === 'linux') {
    const res = await runExecFile('iptables', ['-L', LINUX_CHAIN, '-n'], 5000);
    const active = res.ok;
    return {
      active,
      ruleCount: active ? res.stdout.split('\n').length : 0,
      blockedProfiles: active ? 1 : 0,
      staleRecoveryNeeded: Boolean(saved?.active && active),
      targetIp: saved?.targetIp || null,
    };
  }

  if (process.platform !== 'win32') {
    return { active: false, ruleCount: 0, blockedProfiles: 0, staleRecoveryNeeded: false, targetIp: null };
  }

  const res = await runPowerShell(
    `$rules = @(Get-NetFirewallRule -Group '${KILLSWITCH_GROUP}' -ErrorAction SilentlyContinue); ` +
      `$blocked = @(Get-NetFirewallProfile | Where-Object { $_.DefaultOutboundAction -eq 'Block' }); ` +
      `@{ ruleCount = $rules.Count; blockedProfiles = $blocked.Count } | ConvertTo-Json -Compress`
  );

  let ruleCount = 0;
  let blockedProfiles = 0;
  if (res.ok && res.stdout) {
    try {
      const parsed = JSON.parse(res.stdout);
      ruleCount = parsed.ruleCount || 0;
      blockedProfiles = parsed.blockedProfiles || 0;
    } catch {
      // ignore parse errors
    }
  }

  return {
    active: ruleCount > 0 || blockedProfiles > 0,
    ruleCount,
    blockedProfiles,
    staleRecoveryNeeded: Boolean(saved?.active && (ruleCount > 0 || blockedProfiles > 0)),
    targetIp: saved?.targetIp || null,
  };
}

async function enableKillSwitchLinux({ userDataDir, serverIp, serverPort, proto }) {
  const safeProto = proto === 'udp' ? 'udp' : 'tcp';
  const statePath = getKillSwitchStatePath(userDataDir);
  fs.writeFileSync(statePath, JSON.stringify({ active: true, targetIp: serverIp }, null, 2), 'utf-8');

  // Clean any leftover chain first
  await disableKillSwitchLinux(userDataDir, true).catch(() => {});

  const cmds = [
    ['-N', LINUX_CHAIN],
    ['-A', LINUX_CHAIN, '-o', 'lo', '-j', 'ACCEPT'],
    ['-A', LINUX_CHAIN, '-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-j', 'ACCEPT'],
    ['-A', LINUX_CHAIN, '-d', '10.0.0.0/8', '-j', 'ACCEPT'],
    ['-A', LINUX_CHAIN, '-d', '172.16.0.0/12', '-j', 'ACCEPT'],
    ['-A', LINUX_CHAIN, '-d', '192.168.0.0/16', '-j', 'ACCEPT'],
    ['-A', LINUX_CHAIN, '-p', 'udp', '--dport', '67:68', '-j', 'ACCEPT'],
    ['-A', LINUX_CHAIN, '-p', safeProto, '-d', serverIp, '--dport', String(Number(serverPort)), '-j', 'ACCEPT'],
    ['-A', LINUX_CHAIN, '-o', 'tun+', '-j', 'ACCEPT'],
    ['-A', LINUX_CHAIN, '-j', 'DROP'],
    ['-I', 'OUTPUT', '1', '-j', LINUX_CHAIN],
  ];

  for (const args of cmds) {
    const res = await runExecFile('iptables', args, 5000);
    if (!res.ok) {
      await disableKillSwitchLinux(userDataDir, true).catch(() => {});
      throw new Error(`iptables Kill Switch failed (${args.join(' ')}): ${res.stderr || res.stdout}`);
    }
  }
  return { armed: true, serverIp, serverPort, proto: safeProto.toUpperCase() };
}

async function disableKillSwitchLinux(userDataDir, quiet = false) {
  await runExecFile('iptables', ['-D', 'OUTPUT', '-j', LINUX_CHAIN], 5000);
  await runExecFile('iptables', ['-F', LINUX_CHAIN], 5000);
  const res = await runExecFile('iptables', ['-X', LINUX_CHAIN], 5000);
  const statePath = getKillSwitchStatePath(userDataDir);
  if (fs.existsSync(statePath)) {
    try {
      fs.unlinkSync(statePath);
    } catch {
      // ignore
    }
  }
  if (!quiet && !res.ok && !res.stderr.includes('No chain')) {
    throw new Error(`Failed to reset iptables Kill Switch: ${res.stderr || res.stdout}`);
  }
  return { armed: false };
}

/**
 * Arms OS Firewall Kill Switch (Windows WFP or Linux iptables) so non-VPN
 * outbound traffic is blocked if the tunnel drops. Requires Admin/root.
 */
async function enableKillSwitch({ userDataDir, serverIp, serverPort, proto, openvpnPath }) {
  if (!isValidIPv4(serverIp)) throw new Error('Kill Switch rejected invalid server IP');
  if (!isValidPort(serverPort)) throw new Error('Kill Switch rejected invalid server port');
  const isAdmin = await checkAdminPrivileges();
  if (!isAdmin) {
    throw new Error('Administrator/root privileges are required to arm the Firewall Kill Switch.');
  }

  if (process.platform === 'linux') {
    return enableKillSwitchLinux({ userDataDir, serverIp, serverPort, proto });
  }
  if (process.platform !== 'win32') {
    throw new Error(`Kill Switch is not supported on ${process.platform}`);
  }

  const safeProto = proto === 'udp' ? 'UDP' : 'TCP';
  const safeOpenvpnPath = String(openvpnPath || '').replace(/'/g, "''");
  const statePath = getKillSwitchStatePath(userDataDir);

  if (!fs.existsSync(statePath)) {
    const profRes = await runPowerShell(
      `Get-NetFirewallProfile | Select-Object Name, DefaultOutboundAction | ConvertTo-Json -Compress`
    );
    let previousProfiles = [
      { Name: 'Domain', DefaultOutboundAction: 0 },
      { Name: 'Private', DefaultOutboundAction: 0 },
      { Name: 'Public', DefaultOutboundAction: 0 },
    ];
    if (profRes.ok && profRes.stdout) {
      try {
        previousProfiles = JSON.parse(profRes.stdout);
      } catch {
        // fallback
      }
    }
    fs.writeFileSync(
      statePath,
      JSON.stringify({ active: true, targetIp: serverIp, previousProfiles }, null, 2),
      'utf-8'
    );
  }

  const psScript = `
    $ErrorActionPreference = 'Stop'
    Remove-NetFirewallRule -Group '${KILLSWITCH_GROUP}' -ErrorAction SilentlyContinue

    New-NetFirewallRule -DisplayName 'AegisVPN KS Loopback' -Group '${KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -RemoteAddress 127.0.0.0/8 | Out-Null
    New-NetFirewallRule -DisplayName 'AegisVPN KS LAN 10' -Group '${KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -RemoteAddress 10.0.0.0/8 | Out-Null
    New-NetFirewallRule -DisplayName 'AegisVPN KS LAN 172' -Group '${KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -RemoteAddress 172.16.0.0/12 | Out-Null
    New-NetFirewallRule -DisplayName 'AegisVPN KS LAN 192' -Group '${KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -RemoteAddress 192.168.0.0/16 | Out-Null
    New-NetFirewallRule -DisplayName 'AegisVPN KS DHCP' -Group '${KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -Protocol UDP -RemotePort 67,68 | Out-Null
    New-NetFirewallRule -DisplayName 'AegisVPN KS Endpoint' -Group '${KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -Protocol ${safeProto} -RemoteAddress ${serverIp} -RemotePort ${Number(serverPort)} | Out-Null
    ${
      safeOpenvpnPath
        ? `New-NetFirewallRule -DisplayName 'AegisVPN KS Engine' -Group '${KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -Program '${safeOpenvpnPath}' -RemoteAddress ${serverIp} | Out-Null`
        : ''
    }
    New-NetFirewallRule -DisplayName 'AegisVPN KS Wintun' -Group '${KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -InterfaceAlias '*Wintun*','*OpenVPN*','*TAP*','*Aegis*' | Out-Null
    Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Block
  `;

  const res = await runPowerShell(psScript, 20000);
  if (!res.ok) {
    await disableKillSwitch(userDataDir).catch(() => {});
    throw new Error(`Failed to arm Kill Switch: ${res.stderr || res.stdout}`);
  }

  return { armed: true, serverIp, serverPort, proto: safeProto };
}

async function disableKillSwitch(userDataDir) {
  const isAdmin = await checkAdminPrivileges();
  if (!isAdmin) {
    throw new Error('Administrator/root privileges are required to reset Firewall rules.');
  }

  if (process.platform === 'linux') {
    return disableKillSwitchLinux(userDataDir, false);
  }

  const statePath = getKillSwitchStatePath(userDataDir);
  const psScript = `
    Remove-NetFirewallRule -Group '${KILLSWITCH_GROUP}' -ErrorAction SilentlyContinue
    Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction NotConfigured
  `;

  const res = await runPowerShell(psScript, 15000);
  if (fs.existsSync(statePath)) {
    try {
      fs.unlinkSync(statePath);
    } catch {
      // ignore
    }
  }
  if (!res.ok) {
    throw new Error(`Failed to disarm Kill Switch: ${res.stderr || res.stdout}`);
  }
  return { armed: false };
}

async function enableIpv6LeakBlock(userDataDir) {
  const isAdmin = await checkAdminPrivileges();
  if (!isAdmin) return { blocked: false, reason: 'not-admin' };

  const statePath = path.join(userDataDir, 'ipv6-block-state.json');
  fs.mkdirSync(userDataDir, { recursive: true });
  fs.writeFileSync(statePath, JSON.stringify({ active: true }, null, 2), 'utf-8');

  if (process.platform === 'linux') {
    await disableIpv6LeakBlock(userDataDir, true).catch(() => {});
    const cmds = [
      ['-N', LINUX_V6_CHAIN],
      ['-A', LINUX_V6_CHAIN, '-d', '2000::/3', '-j', 'REJECT', '--reject-with', 'icmp6-adm-prohibited'],
      ['-A', LINUX_V6_CHAIN, '-d', 'fc00::/7', '-j', 'REJECT', '--reject-with', 'icmp6-adm-prohibited'],
      ['-I', 'OUTPUT', '1', '-j', LINUX_V6_CHAIN],
    ];
    for (const args of cmds) {
      const res = await runExecFile('ip6tables', args, 5000);
      if (!res.ok) {
        await disableIpv6LeakBlock(userDataDir, true).catch(() => {});
        throw new Error(`ip6tables IPv6 block failed: ${res.stderr || res.stdout}`);
      }
    }
    return { blocked: true };
  }

  if (process.platform !== 'win32') return { blocked: false };

  const psScript = `
    $ErrorActionPreference = 'Stop'
    Remove-NetFirewallRule -Group '${IPV6BLOCK_GROUP}' -ErrorAction SilentlyContinue
    New-NetFirewallRule -DisplayName 'AegisVPN IPv6 Global Block' -Group '${IPV6BLOCK_GROUP}' -Profile Any -Direction Outbound -Action Block -RemoteAddress 2000::/3 | Out-Null
    New-NetFirewallRule -DisplayName 'AegisVPN IPv6 ULA Block' -Group '${IPV6BLOCK_GROUP}' -Profile Any -Direction Outbound -Action Block -RemoteAddress fc00::/7 | Out-Null
  `;
  const res = await runPowerShell(psScript, 15000);
  if (!res.ok) {
    throw new Error(`Failed to block IPv6 leaks: ${res.stderr || res.stdout}`);
  }
  return { blocked: true };
}

async function disableIpv6LeakBlock(userDataDir, quiet = false) {
  const statePath = path.join(userDataDir, 'ipv6-block-state.json');
  const isAdmin = await checkAdminPrivileges();
  if (!isAdmin) return { blocked: false };

  if (process.platform === 'linux') {
    await runExecFile('ip6tables', ['-D', 'OUTPUT', '-j', LINUX_V6_CHAIN], 5000);
    await runExecFile('ip6tables', ['-F', LINUX_V6_CHAIN], 5000);
    await runExecFile('ip6tables', ['-X', LINUX_V6_CHAIN], 5000);
  } else if (process.platform === 'win32') {
    const res = await runPowerShell(
      `Remove-NetFirewallRule -Group '${IPV6BLOCK_GROUP}' -ErrorAction SilentlyContinue`,
      12000
    );
    if (!quiet && !res.ok) {
      throw new Error(`Failed to clear IPv6 block rules: ${res.stderr || res.stdout}`);
    }
  }

  if (fs.existsSync(statePath)) {
    try {
      fs.unlinkSync(statePath);
    } catch {
      // ignore
    }
  }
  return { blocked: false };
}

async function cleanupStaleIpv6Block(userDataDir) {
  const statePath = path.join(userDataDir, 'ipv6-block-state.json');
  if (fs.existsSync(statePath)) {
    await disableIpv6LeakBlock(userDataDir, true).catch(() => {});
  }
}

module.exports = {
  checkAdminPrivileges,
  relaunchAsAdmin,
  getKillSwitchStatus,
  enableKillSwitch,
  disableKillSwitch,
  enableIpv6LeakBlock,
  disableIpv6LeakBlock,
  cleanupStaleIpv6Block,
};
