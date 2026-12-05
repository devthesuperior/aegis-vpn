const EventEmitter = require('events');
const { spawn, execFile } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const path = require('path');
const { sanitizeOvpnConfig } = require('./ovpnSanitizer');
const { resolveRawOvpnForServer, probeServer } = require('./serverService');
const {
  checkAdminPrivileges,
  enableKillSwitch,
  disableKillSwitch,
  enableIpv6LeakBlock,
  disableIpv6LeakBlock,
} = require('./securityManager');
const { enableHostsAdBlock, disableHostsAdBlock } = require('./adBlocker');

function getFreeLocalPort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

class VpnEngine extends EventEmitter {
  constructor(app) {
    super();
    this.app = app;
    this.process = null;
    this.mgmtSocket = null;
    this.state = 'DISCONNECTED'; // DISCONNECTED | CONNECTING | CONNECTED | DISCONNECTING | ERROR
    this.activeServer = null;
    this.activeMeta = null;
    this.tunnelIp = null;
    this.connectedAt = null;
    this.lastError = null;
    this.lastBytesIn = 0;
    this.lastBytesOut = 0;
    this.lastByteTs = 0;
    this.intentionalStop = false;
    this.failoverCancelled = false;
    this.preserveSecuritySwitch = false;
    this.killSwitchArmed = false;
    this.ipv6BlockArmed = false;
    this.adBlockArmed = false;
    this.settings = {
      dnsMode: 'adguard',
      blockOutsideDns: true,
      blockIpv6: true,
      killSwitch: false,
      autoReconnect: true,
      adBlock: true,
      adBlockAlwaysOn: false,
    };
  }

  getUserDataDir() {
    return this.app.getPath('userData');
  }

  resolveOpenVpnBinary() {
    if (process.platform === 'linux') {
      const candidates = ['/usr/sbin/openvpn', '/usr/bin/openvpn', '/sbin/openvpn', '/usr/local/sbin/openvpn'];
      for (const candidate of candidates) {
        if (fs.existsSync(candidate)) {
          return { exePath: candidate, binDir: path.dirname(candidate), hasWintun: false };
        }
      }
      return null;
    }
    const candidates = [
      path.join(process.resourcesPath || '', 'bin', 'openvpn.exe'),
      path.join(__dirname, '..', '..', 'resources', 'bin', 'openvpn.exe'),
      'C:\\Program Files\\OpenVPN\\bin\\openvpn.exe',
      'C:\\Program Files (x86)\\OpenVPN\\bin\\openvpn.exe',
    ];
    for (const candidate of candidates) {
      if (candidate && fs.existsSync(candidate)) {
        return {
          exePath: candidate,
          binDir: path.dirname(candidate),
          hasWintun: fs.existsSync(path.join(path.dirname(candidate), 'wintun.dll')),
        };
      }
    }
    return null;
  }

  updateSettings(partial) {
    this.settings = { ...this.settings, ...partial };
    return this.settings;
  }

  emitLog(level, message) {
    this.emit('log', {
      ts: new Date().toISOString(),
      level,
      message: String(message),
    });
  }

  emitStatus(extra = {}) {
    this.emit('status', {
      state: this.state,
      server: this.activeServer
        ? {
            ip: this.activeServer.ip,
            hostname: this.activeServer.hostname,
            countryCode: this.activeServer.countryCode,
            countryLong: this.activeServer.countryLong,
            port: this.activeMeta?.remotePort || this.activeServer.port,
            proto: this.activeMeta?.proto || this.activeServer.proto,
            cipher: this.activeMeta?.cipher || this.activeServer.cipher,
          }
        : null,
      tunnelIp: this.tunnelIp,
      connectedAt: this.connectedAt,
      error: this.lastError,
      killSwitchArmed: this.killSwitchArmed,
      ...extra,
    });
  }

  runBin(exe, args, cwd, timeoutMs = 25000) {
    return new Promise((resolve) => {
      execFile(exe, args, { cwd, timeout: timeoutMs, windowsHide: true }, (err, stdout, stderr) => {
        resolve({
          ok: !err,
          code: err ? err.code : 0,
          stdout: (stdout || '').trim(),
          stderr: (stderr || '').trim(),
        });
      });
    });
  }

  async listWindowsAdapters(bin) {
    const res = await this.runBin(bin.exePath, ['--show-adapters'], bin.binDir, 8000);
    const out = `${res.stdout}\n${res.stderr}`;
    const adapters = [];
    for (const raw of out.split(/\r?\n/)) {
      const line = raw.trim();
      const m = line.match(/^'([^']+)'\s+\{[^}]+\}\s+(\S+)/);
      if (m) {
        adapters.push({ name: m[1], driver: m[2].toLowerCase() });
      }
    }
    return adapters;
  }

  async ensureWindowsAdapter(bin) {
    if (process.platform !== 'win32') return { driver: null };
    let adapters = await this.listWindowsAdapters(bin);
    if (adapters.length === 0) {
      const tapInstaller = path.join(bin.binDir, 'tap-windows-setup.exe');
      if (fs.existsSync(tapInstaller)) {
        this.emitLog('info', 'No virtual VPN adapter found — installing signed TAP-Windows6 driver...');
        this.emitStatus({ statusNote: 'Installing Windows TAP-Windows6 adapter...' });
        const inst = await this.runBin(tapInstaller, ['/S'], bin.binDir, 45000);
        if (!inst.ok) {
          this.emitLog('warn', `TAP driver installer exited (${inst.code}): ${inst.stderr || inst.stdout}`);
        }
        adapters = await this.listWindowsAdapters(bin);
      }

      if (adapters.length === 0) {
        const tapctl = path.join(bin.binDir, 'tapctl.exe');
        if (fs.existsSync(tapctl)) {
          this.emitLog('info', 'Creating virtual TAP adapter via tapctl...');
          await this.runBin(tapctl, ['create', '--hwid', 'tap0901'], bin.binDir, 20000);
          adapters = await this.listWindowsAdapters(bin);
        }
      }
    }

    if (adapters.length === 0) {
      throw new Error(
        'No TAP-Windows6 or Wintun adapter could be initialized. Try running AegisVPN as Administrator.'
      );
    }

    const tap = adapters.find((a) => a.driver.includes('tap'));
    const wintun = adapters.find((a) => a.driver.includes('wintun'));
    return {
      driver: tap ? 'tap-windows6' : wintun ? 'wintun' : 'tap-windows6',
      adapterName: (tap || wintun || adapters[0]).name,
    };
  }

  async connect(server, overrideSettings = null) {
    if (this.process) {
      await this.disconnect(true);
    }
    if (overrideSettings) {
      this.updateSettings(overrideSettings);
    }

    const bin = this.resolveOpenVpnBinary();
    if (!bin) {
      throw new Error(
        process.platform === 'linux'
          ? 'OpenVPN binary not found. Install it with: sudo apt install openvpn'
          : 'OpenVPN binary (openvpn.exe) not found in resources/bin or Program Files.'
      );
    }

    const isAdmin = await checkAdminPrivileges();
    if (!isAdmin) {
      throw new Error('ADMIN_REQUIRED: Creating a VPN tunnel requires Administrator/root privileges.');
    }

    this.intentionalStop = false;
    this.preserveSecuritySwitch = false;
    this.activeServer = server;
    this.tunnelIp = null;
    this.connectedAt = null;
    this.lastError = null;
    this.lastBytesIn = 0;
    this.lastBytesOut = 0;
    this.lastByteTs = 0;
    this.state = 'CONNECTING';
    this.emitStatus();

    const winAdapter =
      process.platform === 'win32'
        ? await this.ensureWindowsAdapter(bin).catch((err) => {
            this.lastError = err.message;
            this.state = 'ERROR';
            this.emitLog('error', err.message);
            this.emitStatus();
            throw err;
          })
        : { driver: null };

    const userData = this.getUserDataDir();
    fs.mkdirSync(userData, { recursive: true });
    const ovpnPath = path.join(userData, 'active.ovpn');
    const mgmtPassPath = path.join(userData, 'mgmt.pw');
    const authPassPath = path.join(userData, 'auth.pw');
    const mgmtPassword = crypto.randomBytes(24).toString('hex');
    const mgmtPort = await getFreeLocalPort();

    let useAuthFile = null;
    if (!server.isCustom) {
      fs.writeFileSync(authPassPath, 'vpn\nvpn\n', { encoding: 'utf-8', mode: 0o600 });
      useAuthFile = authPassPath;
    }

    const adDnsModes = new Set(['adguard', 'controld_ads', 'mullvad_ads']);
    const effectiveDnsMode =
      this.settings.adBlock && !adDnsModes.has(this.settings.dnsMode)
        ? 'adguard'
        : this.settings.dnsMode;

    let activePort = server.detectedPort || server.port;
    let activeProto = server.detectedProto || server.proto;
    if (!server.hasVerifiedConfig && !server.detectedPort && !server.isCustom) {
      const probeRes = await probeServer(server, 1500).catch(() => null);
      if (probeRes?.reachable && probeRes.detectedPort) {
        activePort = probeRes.detectedPort;
        activeProto = probeRes.detectedProto || activeProto;
      }
    }

    const rawOvpn = resolveRawOvpnForServer(server, { detectedPort: activePort, detectedProto: activeProto });
    const { config, meta } = sanitizeOvpnConfig(rawOvpn, {
      dnsMode: effectiveDnsMode,
      blockOutsideDns: this.settings.blockOutsideDns,
      blockIpv6: this.settings.blockIpv6,
      windowsDriver: winAdapter.driver,
      authUserPassFile: useAuthFile,
      platform: process.platform,
      overridePort: activePort,
      overrideProto: activeProto,
    });
    this.activeMeta = meta;

    this.emitLog(
      'security',
      `Sanitized .ovpn profile for ${meta.remoteIp}:${meta.remotePort}/${meta.proto.toUpperCase()} ` +
        `(script-security=0, stripped ${meta.strippedCount} untrusted directives, ` +
        `DNS=${effectiveDnsMode}, block-outside-dns=${this.settings.blockOutsideDns}, block-ipv6=${this.settings.blockIpv6})`
    );

    fs.writeFileSync(ovpnPath, config, { encoding: 'utf-8', mode: 0o600 });
    fs.writeFileSync(mgmtPassPath, `${mgmtPassword}\n`, { encoding: 'utf-8', mode: 0o600 });

    if (this.settings.adBlock && !this.adBlockArmed) {
      try {
        const resAd = await enableHostsAdBlock(userData);
        this.adBlockArmed = Boolean(resAd.active);
        this.emitLog('security', `Web & YouTube Ad Blocker active (${resAd.domainCount} domains + ${effectiveDnsMode} DNS).`);
      } catch (err) {
        this.emitLog('warn', `Ad Blocker warning: ${err.message}`);
      }
    }

    if (this.settings.blockIpv6 && !this.ipv6BlockArmed) {
      try {
        const resV6 = await enableIpv6LeakBlock(userData);
        if (resV6.blocked) {
          this.ipv6BlockArmed = true;
          this.emitLog('security', 'OS-level IPv6 leak firewall block enabled (2000::/3 & fc00::/7).');
        }
      } catch (err) {
        this.emitLog('warn', `IPv6 firewall block warning: ${err.message}`);
      }
    }

    if (this.settings.killSwitch) {
      const fwLabel = process.platform === 'linux' ? 'iptables' : 'Windows Firewall';
      this.emitLog('security', `Arming ${fwLabel} Kill Switch for ${meta.remoteIp}:${meta.remotePort}...`);
      await enableKillSwitch({
        userDataDir: userData,
        serverIp: meta.remoteIp,
        serverPort: meta.remotePort,
        proto: meta.proto,
        openvpnPath: bin.exePath,
      });
      this.killSwitchArmed = true;
      this.emitLog('security', `${fwLabel} Kill Switch armed.`);
      this.emitStatus();
    }

    const args = [
      '--config',
      ovpnPath,
      '--management',
      '127.0.0.1',
      String(mgmtPort),
      mgmtPassPath,
      '--management-signal',
    ];

    const drvLabel =
      process.platform === 'linux' ? 'Linux TUN' : winAdapter.driver || 'TAP-Windows6';
    this.emitLog('info', `Starting OpenVPN (${drvLabel})...`);

    const child = spawn(bin.exePath, args, {
      cwd: bin.binDir,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    this.process = child;

    let connectTimeout = setTimeout(() => {
      if (this.state === 'CONNECTING' && this.process === child) {
        this.lastError = 'Connection timed out after 25s — relay may be unreachable.';
        this.emitLog('error', this.lastError);
        this.disconnect(true).catch(() => {});
      }
    }, 25000);

    const handleTextChunk = (chunk, isErr = false) => {
      const lines = chunk.toString('utf-8').split(/\r?\n/);
      for (const line of lines) {
        const clean = line.trim();
        if (!clean) continue;
        if (clean.includes('Initialization Sequence Completed')) {
          clearTimeout(connectTimeout);
          this.lastError = null;
          this.state = 'CONNECTED';
          this.connectedAt = this.connectedAt || new Date().toISOString();
          this.emitLog('success', `Tunnel established! Protected via ${meta.remoteIp} (${server.countryLong})`);
          this.emitStatus();
        } else if (
          clean.includes('AUTH_FAILED') ||
          clean.includes('Fatal error') ||
          clean.includes('Options error') ||
          clean.includes('TLS Error') ||
          clean.includes('Connection refused') ||
          clean.includes('There are no TAP-Windows')
        ) {
          this.lastError = clean;
          this.emitLog('error', clean);
        } else {
          this.emitLog(isErr ? 'warn' : 'openvpn', clean);
        }
      }
    };

    child.stdout.on('data', (d) => handleTextChunk(d, false));
    child.stderr.on('data', (d) => handleTextChunk(d, true));

    child.on('exit', async (code, signal) => {
      clearTimeout(connectTimeout);
      if (this.mgmtSocket) {
        this.mgmtSocket.destroy();
        this.mgmtSocket = null;
      }
      this.process = null;
      this.cleanupTempFiles();

      const wasIntentional = this.intentionalStop;
      this.emitLog(wasIntentional ? 'info' : 'warn', `OpenVPN exited (code=${code}, signal=${signal || 'none'}).`);

      if (wasIntentional && !this.preserveSecuritySwitch) {
        if (this.killSwitchArmed) {
          try {
            await disableKillSwitch(this.getUserDataDir());
            this.killSwitchArmed = false;
            this.emitLog('security', 'Firewall Kill Switch disarmed.');
          } catch (err) {
            this.emitLog('error', `Kill Switch cleanup error: ${err.message}`);
          }
        }
        if (this.ipv6BlockArmed) {
          await disableIpv6LeakBlock(this.getUserDataDir(), true).catch(() => {});
          this.ipv6BlockArmed = false;
          this.emitLog('security', 'IPv6 leak firewall block released.');
        }
        if (this.adBlockArmed && !this.settings.adBlockAlwaysOn) {
          await disableHostsAdBlock(true).catch(() => {});
          this.adBlockArmed = false;
          this.emitLog('security', 'Hosts Ad Blocker released.');
        }
      } else if (!wasIntentional && this.killSwitchArmed) {
        this.emitLog('security', 'Tunnel dropped unexpectedly — Kill Switch REMAINS ARMED to block leaks!');
      }

      this.state = wasIntentional ? 'DISCONNECTED' : 'ERROR';
      if (!wasIntentional && !this.lastError) {
        this.lastError = `OpenVPN stopped unexpectedly (code ${code}).`;
      }
      const lastSrv = this.activeServer;
      if (wasIntentional) {
        this.activeServer = null;
        this.activeMeta = null;
        this.tunnelIp = null;
        this.connectedAt = null;
      }
      this.emit('traffic', { rxBps: 0, txBps: 0, totalRx: this.lastBytesIn, totalTx: this.lastBytesOut });
      this.emitStatus({ exitCode: code });

      if (!wasIntentional && !this.failoverCancelled && this.settings.autoReconnect && lastSrv && this.connectedAt) {
        this.emitLog('info', `Auto-reconnect enabled: retrying ${lastSrv.ip} in 2.5s...`);
        setTimeout(() => {
          if (!this.intentionalStop && !this.process && this.state === 'ERROR') {
            this.connect(lastSrv).catch((err) => this.emitLog('error', `Auto-reconnect failed: ${err.message}`));
          }
        }, 2500);
      }
    });

    // Attach to management interface shortly after spawn
    setTimeout(() => {
      if (this.process === child) {
        this.attachManagement(mgmtPort, mgmtPassword, connectTimeout);
      }
    }, 450);

    return { ok: true };
  }

  attachManagement(port, password, connectTimeout, retries = 8) {
    if (!this.process) return;
    const sock = new net.Socket();
    let authenticated = false;
    let buffer = '';

    sock.connect(port, '127.0.0.1', () => {
      this.mgmtSocket = sock;
    });

    sock.on('data', (chunk) => {
      buffer += chunk.toString('utf-8');
      if (!authenticated && buffer.includes('ENTER PASSWORD:')) {
        sock.write(`${password}\n`);
        buffer = '';
        authenticated = true;
        return;
      }

      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() || '';

      for (const raw of lines) {
        const line = raw.trim();
        if (!line) continue;

        if (line.startsWith('SUCCESS: password is correct')) {
          sock.write('state on\nbytecount 1\n');
          continue;
        }

        if (line.startsWith('>STATE:')) {
          // >STATE:ts,STATE_NAME,desc,local_ip,remote_ip,...
          const parts = line.slice(7).split(',');
          const st = parts[1];
          const localIp = parts[3];
          if (localIp && localIp !== '') {
            this.tunnelIp = localIp;
          }
          if (st === 'CONNECTED') {
            clearTimeout(connectTimeout);
            this.state = 'CONNECTED';
            this.connectedAt = this.connectedAt || new Date().toISOString();
            this.emitStatus();
          } else if (st === 'RECONNECTING') {
            this.state = 'CONNECTING';
            this.emitStatus();
          }
          continue;
        }

        if (line.startsWith('>BYTECOUNT:')) {
          const [inStr, outStr] = line.slice(11).split(',');
          const bytesIn = Number(inStr) || 0;
          const bytesOut = Number(outStr) || 0;
          const now = Date.now();
          let rxBps = 0;
          let txBps = 0;
          if (this.lastByteTs > 0 && now > this.lastByteTs) {
            const dt = (now - this.lastByteTs) / 1000;
            rxBps = Math.max(0, (bytesIn - this.lastBytesIn) / dt);
            txBps = Math.max(0, (bytesOut - this.lastBytesOut) / dt);
          }
          this.lastBytesIn = bytesIn;
          this.lastBytesOut = bytesOut;
          this.lastByteTs = now;
          this.emit('traffic', { rxBps, txBps, totalRx: bytesIn, totalTx: bytesOut });
        }
      }
    });

    sock.on('error', () => {
      sock.destroy();
      if (this.mgmtSocket === sock) this.mgmtSocket = null;
      if (this.process && retries > 0) {
        setTimeout(() => this.attachManagement(port, password, connectTimeout, retries - 1), 350);
      }
    });
  }

  cleanupTempFiles() {
    const userData = this.getUserDataDir();
    for (const file of ['active.ovpn', 'mgmt.pw', 'auth.pw']) {
      try {
        const p = path.join(userData, file);
        if (fs.existsSync(p)) fs.unlinkSync(p);
      } catch {
        // ignore
      }
    }
  }

  async connectWithFailover(candidates, overrideSettings = null) {
    if (!Array.isArray(candidates) || candidates.length === 0) {
      throw new Error('No candidate servers provided.');
    }
    if (overrideSettings) {
      this.updateSettings(overrideSettings);
    }
    this.failoverCancelled = false;
    const list = candidates.slice(0, 3);

    for (let i = 0; i < list.length; i++) {
      if (this.failoverCancelled) {
        throw new Error('Connection cancelled by user.');
      }
      const srv = list[i];
      this.emitLog('info', `Failover connect attempt ${i + 1}/${list.length}: ${srv.hostname} (${srv.ip})`);

      let cleanupWait = () => {};
      const statusWait = new Promise((resolve) => {
        const timer = setTimeout(() => {
          cleanupWait();
          resolve(false);
        }, 20000);

        const onStatus = (st) => {
          if (st.state === 'CONNECTED') {
            cleanupWait();
            resolve(true);
          } else if (st.state === 'ERROR' || st.state === 'DISCONNECTED') {
            cleanupWait();
            resolve(false);
          }
        };

        cleanupWait = () => {
          clearTimeout(timer);
          this.removeListener('status', onStatus);
        };
        this.on('status', onStatus);
      });

      try {
        await this.connect(srv);
      } catch (err) {
        cleanupWait();
        if (i === list.length - 1) {
          await this.disconnect().catch(() => {});
          throw err;
        }
        continue;
      }

      const ok = await statusWait;
      if (ok) {
        return { ok: true, server: srv };
      }
      if (this.failoverCancelled) {
        await this.disconnect().catch(() => {});
        throw new Error('Connection cancelled by user.');
      }
      await this.disconnect(true).catch(() => {});
    }
    await this.disconnect().catch(() => {});
    throw new Error(this.lastError || `All ${list.length} failover relays failed to establish a tunnel.`);
  }

  async disconnect(preserveFailover = false) {
    this.intentionalStop = true;
    this.preserveSecuritySwitch = preserveFailover;
    if (!preserveFailover) {
      this.failoverCancelled = true;
    }
    if (!this.process) {
      if (!preserveFailover) {
        if (this.killSwitchArmed) {
          await disableKillSwitch(this.getUserDataDir()).catch(() => {});
          this.killSwitchArmed = false;
        }
        if (this.ipv6BlockArmed) {
          await disableIpv6LeakBlock(this.getUserDataDir(), true).catch(() => {});
          this.ipv6BlockArmed = false;
        }
        if (this.adBlockArmed && !this.settings.adBlockAlwaysOn) {
          await disableHostsAdBlock(true).catch(() => {});
          this.adBlockArmed = false;
        }
      }
      this.state = 'DISCONNECTED';
      this.activeServer = null;
      this.tunnelIp = null;
      this.connectedAt = null;
      this.emitStatus();
      return { ok: true };
    }

    this.state = 'DISCONNECTING';
    this.emitStatus();
    this.emitLog('info', 'Disconnecting tunnel gracefully...');

    const proc = this.process;
    await new Promise((resolve) => {
      let finished = false;
      const done = () => {
        if (finished) return;
        finished = true;
        resolve();
      };

      proc.once('exit', done);

      if (this.mgmtSocket && !this.mgmtSocket.destroyed) {
        try {
          this.mgmtSocket.write('signal SIGTERM\n');
        } catch {
          // fallback below
        }
      }

      setTimeout(() => {
        if (!finished && this.process === proc) {
          try {
            proc.kill('SIGTERM');
          } catch {
            // ignore
          }
        }
      }, 2000);

      setTimeout(() => {
        if (!finished && this.process === proc) {
          try {
            proc.kill('SIGKILL');
          } catch {
            // ignore
          }
        }
        done();
      }, 5000);
    });

    return { ok: true };
  }
}

module.exports = { VpnEngine };
