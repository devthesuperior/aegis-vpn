const { execFile, spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const { isValidIPv4, isValidPort } = require('./ovpnSanitizer');

const KILLSWITCH_GROUP = 'AegisVPN_KillSwitch';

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
  const res = await runExecFile('net', ['session'], 5000);
  return res.ok;
}

function relaunchAsAdmin(app) {
  const isPackaged = app.isPackaged;
  const exePath = process.execPath;
  const argList = isPackaged
    ? ''
    : ` -ArgumentList '${path.resolve(app.getAppPath()).replace(/'/g, "''")}'`;
  const psCmd = `Start-Process -FilePath '${exePath.replace(/'/g, "''")}'${argList} -Verb RunAs`;

  const child = spawn(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', psCmd],
    { detached: true, stdio: 'ignore', windowsHide: true }
  );
  child.unref();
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

/**
 * Arms Windows Defender Firewall Kill Switch so non-VPN outbound traffic is
 * blocked if the tunnel drops. Requires Administrator privileges.
 */
async function enableKillSwitch({ userDataDir, serverIp, serverPort, proto, openvpnPath }) {
  if (!isValidIPv4(serverIp)) throw new Error('Kill Switch rejected invalid server IP');
  if (!isValidPort(serverPort)) throw new Error('Kill Switch rejected invalid server port');
  const isAdmin = await checkAdminPrivileges();
  if (!isAdmin) {
    throw new Error('Administrator privileges are required to arm the Windows Firewall Kill Switch.');
  }

  const safeProto = proto === 'udp' ? 'UDP' : 'TCP';
  const safeOpenvpnPath = String(openvpnPath || '').replace(/'/g, "''");
  const statePath = getKillSwitchStatePath(userDataDir);

  // Capture existing outbound profile policies before modifying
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
        // fallback to default NotConfigured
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

    # Allow loopback & local LAN
    New-NetFirewallRule -DisplayName 'AegisVPN KS Loopback' -Group '${KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -RemoteAddress 127.0.0.0/8 | Out-Null
    New-NetFirewallRule -DisplayName 'AegisVPN KS LAN 10' -Group '${KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -RemoteAddress 10.0.0.0/8 | Out-Null
    New-NetFirewallRule -DisplayName 'AegisVPN KS LAN 172' -Group '${KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -RemoteAddress 172.16.0.0/12 | Out-Null
    New-NetFirewallRule -DisplayName 'AegisVPN KS LAN 192' -Group '${KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -RemoteAddress 192.168.0.0/16 | Out-Null

    # Allow DHCP
    New-NetFirewallRule -DisplayName 'AegisVPN KS DHCP' -Group '${KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -Protocol UDP -RemotePort 67,68 | Out-Null

    # Allow encrypted OpenVPN handshake & transport to active server only
    New-NetFirewallRule -DisplayName 'AegisVPN KS Endpoint' -Group '${KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -Protocol ${safeProto} -RemoteAddress ${serverIp} -RemotePort ${Number(serverPort)} | Out-Null

    # Allow OpenVPN binary & Wintun/OpenVPN virtual interfaces
    ${
      safeOpenvpnPath
        ? `New-NetFirewallRule -DisplayName 'AegisVPN KS Engine' -Group '${KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -Program '${safeOpenvpnPath}' -RemoteAddress ${serverIp} | Out-Null`
        : ''
    }
    New-NetFirewallRule -DisplayName 'AegisVPN KS Wintun' -Group '${KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -InterfaceAlias '*Wintun*','*OpenVPN*','*TAP*','*Aegis*' | Out-Null

    # Set default outbound action to Block across all profiles
    Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Block
  `;

  const res = await runPowerShell(psScript, 20000);
  if (!res.ok) {
    // Roll back on failure so we never leave the user offline
    await disableKillSwitch(userDataDir).catch(() => {});
    throw new Error(`Failed to arm Kill Switch: ${res.stderr || res.stdout}`);
  }

  return { armed: true, serverIp, serverPort, proto: safeProto };
}

async function disableKillSwitch(userDataDir) {
  const isAdmin = await checkAdminPrivileges();
  if (!isAdmin) {
    throw new Error('Administrator privileges are required to reset Windows Firewall rules.');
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

module.exports = {
  checkAdminPrivileges,
  relaunchAsAdmin,
  getKillSwitchStatus,
  enableKillSwitch,
  disableKillSwitch,
};
