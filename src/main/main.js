const { app, BrowserWindow, ipcMain, Menu, Tray, dialog } = require('electron');
const path = require('path');
const fs = require('fs');
const { VpnEngine } = require('./vpnEngine');
const {
  fetchAllServers,
  probeServer,
  probeServersBatch,
  resolveRawOvpnForServer,
  saveCustomServer,
  removeCustomServer,
} = require('./serverService');
const { sanitizeOvpnConfig, DNS_PRESETS } = require('./ovpnSanitizer');
const {
  checkAdminPrivileges,
  relaunchAsAdmin,
  getKillSwitchStatus,
  disableKillSwitch,
} = require('./securityManager');
const { getPublicIpInfo, runSecurityDiagnostics } = require('./networkCheck');
const { GitHubUpdater } = require('./updater');

let mainWindow = null;
let tray = null;
let vpnEngine = null;
let updater = null;
let isQuitting = false;

function getSettingsPath() {
  return path.join(app.getPath('userData'), 'settings.json');
}

function loadSettings() {
  const defaults = {
    dnsMode: 'cloudflare_sec',
    blockOutsideDns: true,
    blockIpv6: true,
    killSwitch: false,
    autoReconnect: true,
    includeVpnGateExtras: true,
    githubRepo: '',
    favorites: [],
  };
  try {
    const p = getSettingsPath();
    if (fs.existsSync(p)) {
      return { ...defaults, ...JSON.parse(fs.readFileSync(p, 'utf-8')) };
    }
  } catch {
    // ignore
  }
  return defaults;
}

function saveSettings(settings) {
  try {
    fs.mkdirSync(app.getPath('userData'), { recursive: true });
    fs.writeFileSync(getSettingsPath(), JSON.stringify(settings, null, 2), 'utf-8');
  } catch {
    // ignore
  }
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1240,
    height: 790,
    minWidth: 1040,
    minHeight: 690,
    frame: false,
    backgroundColor: '#070b14',
    icon: path.join(__dirname, '..', '..', 'assets', 'icon.png'),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
      webSecurity: true,
    },
  });

  mainWindow.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));

  mainWindow.on('close', (e) => {
    if (!isQuitting && vpnEngine && (vpnEngine.state === 'CONNECTED' || vpnEngine.state === 'CONNECTING')) {
      e.preventDefault();
      mainWindow.hide();
    }
  });
}

function createTray() {
  try {
    const iconPath = path.join(__dirname, '..', '..', 'assets', 'icon.png');
    tray = new Tray(iconPath);
    tray.setToolTip('AegisVPN — Disconnected');
    const contextMenu = Menu.buildFromTemplate([
      {
        label: 'Open AegisVPN',
        click: () => {
          if (mainWindow) {
            mainWindow.show();
            mainWindow.focus();
          }
        },
      },
      {
        label: 'Disconnect VPN',
        click: async () => {
          if (vpnEngine) await vpnEngine.disconnect().catch(() => {});
        },
      },
      { type: 'separator' },
      {
        label: 'Quit & Clean Up',
        click: async () => {
          isQuitting = true;
          if (vpnEngine) await vpnEngine.disconnect().catch(() => {});
          app.quit();
        },
      },
    ]);
    tray.setContextMenu(contextMenu);
    tray.on('double-click', () => {
      if (mainWindow) {
        mainWindow.show();
        mainWindow.focus();
      }
    });
  } catch {
    // Tray optional
  }
}

function registerIpc() {
  ipcMain.handle('window:minimize', () => mainWindow?.minimize());
  ipcMain.handle('window:maximize', () => {
    if (!mainWindow) return;
    if (mainWindow.isMaximized()) mainWindow.unmaximize();
    else mainWindow.maximize();
  });
  ipcMain.handle('window:close', async () => {
    isQuitting = true;
    if (vpnEngine) {
      await vpnEngine.disconnect().catch(() => {});
    }
    app.quit();
  });

  ipcMain.handle('system:info', async () => {
    const [isAdmin, ksStatus, ipInfo] = await Promise.all([
      checkAdminPrivileges(),
      getKillSwitchStatus(app.getPath('userData')),
      getPublicIpInfo().catch(() => null),
    ]);
    const bin = vpnEngine.resolveOpenVpnBinary();
    return {
      platform: process.platform,
      isAdmin,
      killSwitchStatus: ksStatus,
      publicIp: ipInfo,
      openvpnAvailable: Boolean(bin),
      wintunAvailable: Boolean(bin?.hasWintun),
      dnsPresets: DNS_PRESETS,
      appVersion: app.getVersion(),
    };
  });

  ipcMain.handle('system:relaunchAdmin', async () => {
    const launched = await relaunchAsAdmin(app);
    if (!launched) {
      return { ok: false, error: 'Elevation was cancelled or failed to start.' };
    }
    isQuitting = true;
    setTimeout(() => app.quit(), 400);
    return { ok: true };
  });

  ipcMain.handle('settings:get', () => loadSettings());

  ipcMain.handle('settings:update', (_, partial) => {
    const updated = { ...loadSettings(), ...partial };
    saveSettings(updated);
    vpnEngine.updateSettings(updated);
    if (partial.githubRepo !== undefined && updater) {
      updater.setRepoSlug(partial.githubRepo);
    }
    return updated;
  });

  ipcMain.handle('security:resetKillSwitch', async () => {
    await disableKillSwitch(app.getPath('userData'));
    vpnEngine.killSwitchArmed = false;
    vpnEngine.emitLog('security', 'Emergency Kill Switch reset completed — Windows Firewall restored.');
    vpnEngine.emitStatus();
    return { ok: true };
  });

  ipcMain.handle('security:diagnostics', () => runSecurityDiagnostics());

  ipcMain.handle('security:previewOvpn', (_, server) => {
    const settings = loadSettings();
    const bin = vpnEngine.resolveOpenVpnBinary();
    const raw = resolveRawOvpnForServer(server);
    return sanitizeOvpnConfig(raw, {
      dnsMode: settings.dnsMode,
      blockOutsideDns: settings.blockOutsideDns,
      blockIpv6: settings.blockIpv6,
      useWintun: process.platform === 'win32' && Boolean(bin?.hasWintun),
      platform: process.platform,
      overridePort: server.detectedPort || server.port,
      overrideProto: server.detectedProto || server.proto,
    });
  });

  ipcMain.handle('servers:fetch', async (_, opts = {}) => {
    const settings = loadSettings();
    return fetchAllServers({
      includeVpnGateExtras: opts.includeVpnGateExtras ?? settings.includeVpnGateExtras,
      pages: opts.pages ?? 2,
      userDataDir: app.getPath('userData'),
    });
  });

  ipcMain.handle('servers:probeOne', (_, server) => probeServer(server, 1600));

  ipcMain.handle('servers:probe', async (_, servers) => {
    const results = await probeServersBatch(servers, {
      concurrency: 28,
      timeoutMs: 1400,
      onProgress: (prog) => {
        mainWindow?.webContents.send('servers:probe-progress', prog);
      },
    });
    return Array.from(results.values());
  });

  ipcMain.handle('servers:importOvpn', async () => {
    const res = await dialog.showOpenDialog(mainWindow, {
      title: 'Import Custom OpenVPN (.ovpn) Profile',
      filters: [{ name: 'OpenVPN Config', extensions: ['ovpn', 'conf'] }],
      properties: ['openFile'],
    });
    if (res.canceled || !res.filePaths?.[0]) return { canceled: true };
    const filePath = res.filePaths[0];
    const rawOvpn = fs.readFileSync(filePath, 'utf-8');
    const name = path.basename(filePath, path.extname(filePath));
    const entry = saveCustomServer({
      userDataDir: app.getPath('userData'),
      name,
      rawOvpn,
    });
    vpnEngine.emitLog('security', `Imported & validated custom .ovpn profile: ${entry.hostname} (${entry.ip})`);
    return { canceled: false, entry };
  });

  ipcMain.handle('servers:removeCustom', (_, id) => {
    removeCustomServer(app.getPath('userData'), id);
    return { ok: true };
  });

  ipcMain.handle('vpn:connect', async (_, server, overrideSettings) => {
    const merged = { ...loadSettings(), ...(overrideSettings || {}) };
    saveSettings(merged);
    return vpnEngine.connect(server, merged);
  });

  ipcMain.handle('vpn:connectFailover', async (_, candidates, overrideSettings) => {
    const merged = { ...loadSettings(), ...(overrideSettings || {}) };
    saveSettings(merged);
    return vpnEngine.connectWithFailover(candidates, merged);
  });

  ipcMain.handle('vpn:disconnect', () => vpnEngine.disconnect());

  ipcMain.handle('vpn:status', () => ({
    state: vpnEngine.state,
    server: vpnEngine.activeServer,
    tunnelIp: vpnEngine.tunnelIp,
    connectedAt: vpnEngine.connectedAt,
    killSwitchArmed: vpnEngine.killSwitchArmed,
  }));

  // Updater IPC
  ipcMain.handle('updater:getStatus', () => updater.status);
  ipcMain.handle('updater:check', () => updater.checkForUpdates());
  ipcMain.handle('updater:download', () => updater.downloadOrOpenUpdate());
  ipcMain.handle('updater:install', () => updater.quitAndInstall());
  ipcMain.handle('updater:setRepo', (_, slug) => {
    const cleanSlug = updater.setRepoSlug(slug);
    const current = loadSettings();
    saveSettings({ ...current, githubRepo: cleanSlug });
    return updater.status;
  });
}

app.whenReady().then(() => {
  const settings = loadSettings();
  vpnEngine = new VpnEngine(app);
  vpnEngine.updateSettings(settings);

  updater = new GitHubUpdater(app);
  if (settings.githubRepo) {
    updater.setRepoSlug(settings.githubRepo);
  }
  updater.on('status', (st) => {
    mainWindow?.webContents.send('updater:status-changed', st);
  });

  vpnEngine.on('status', (data) => {
    mainWindow?.webContents.send('vpn:status-changed', data);
    if (tray) {
      tray.setToolTip(
        data.state === 'CONNECTED'
          ? `AegisVPN — Secured (${data.server?.countryCode || ''} ${data.server?.ip || ''})`
          : `AegisVPN — ${data.state}`
      );
    }
  });
  vpnEngine.on('traffic', (data) => {
    mainWindow?.webContents.send('vpn:traffic', data);
  });
  vpnEngine.on('log', (data) => {
    mainWindow?.webContents.send('vpn:log', data);
  });

  registerIpc();
  createWindow();
  createTray();

  // Check for GitHub updates cleanly in background if repo is configured
  setTimeout(() => {
    if (updater && updater.isRepoConfigured()) {
      updater.checkForUpdates().catch(() => {});
    }
  }, 4000);
});

app.on('before-quit', async (e) => {
  if (!isQuitting && vpnEngine && vpnEngine.process) {
    e.preventDefault();
    isQuitting = true;
    await vpnEngine.disconnect().catch(() => {});
    app.quit();
  }
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});
