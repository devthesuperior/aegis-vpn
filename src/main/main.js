const { app, BrowserWindow, ipcMain, Menu, Tray, dialog, nativeImage } = require('electron');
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
  disableIpv6LeakBlock,
  cleanupStaleIpv6Block,
} = require('./securityManager');
const { getPublicIpInfo, runSecurityDiagnostics } = require('./networkCheck');
const { GitHubUpdater } = require('./updater');
const {
  getAdBlockStatus,
  refreshBlocklist,
  enableHostsAdBlock,
  disableHostsAdBlock,
} = require('./adBlocker');

let mainWindow = null;
let tray = null;
let vpnEngine = null;
let updater = null;
let isQuitting = false;
let trayBalloonShown = false;

const gotTheLock = app.requestSingleInstanceLock();
if (!gotTheLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.show();
      mainWindow.focus();
    }
  });
}

function getSettingsPath() {
  return path.join(app.getPath('userData'), 'settings.json');
}

function loadSettings() {
  const defaults = {
    dnsMode: 'adguard',
    blockOutsideDns: true,
    blockIpv6: true,
    killSwitch: false,
    autoReconnect: true,
    adBlock: true,
    adBlockAlwaysOn: false,
    includeVpnGateExtras: true,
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
    if (!isQuitting) {
      e.preventDefault();
      hideToTray();
    }
  });
}

function hideToTray() {
  if (!mainWindow) return;
  mainWindow.hide();
  if (tray && process.platform === 'win32' && !trayBalloonShown) {
    trayBalloonShown = true;
    try {
      tray.displayBalloon({
        title: 'AegisVPN is running in background',
        content: 'Right-click the tray icon to turn off VPN or quit.',
      });
    } catch {
      // ignore if notifications disabled
    }
  }
}

function updateTrayMenu(statusData = null) {
  if (!tray) return;
  const st = statusData?.state || vpnEngine?.state || 'DISCONNECTED';
  const srv = statusData?.server || vpnEngine?.activeServer;
  const isActive = st === 'CONNECTED' || st === 'CONNECTING' || vpnEngine?.killSwitchArmed;

  const statusText =
    st === 'CONNECTED' && srv
      ? `Connected: ${srv.countryCode || ''} (${srv.ip})`
      : st === 'CONNECTING' && srv
      ? `Connecting: ${srv.ip}...`
      : 'Status: Disconnected';

  tray.setToolTip(
    st === 'CONNECTED' && srv
      ? `AegisVPN — Connected (${srv.countryCode || ''} ${srv.ip})`
      : `AegisVPN — ${st}`
  );

  const contextMenu = Menu.buildFromTemplate([
    { label: statusText, enabled: false },
    { type: 'separator' },
    {
      label: 'Open AegisVPN',
      click: () => {
        if (mainWindow) {
          if (mainWindow.isMinimized()) mainWindow.restore();
          mainWindow.show();
          mainWindow.focus();
        }
      },
    },
    {
      label: 'Turn Off VPN',
      enabled: Boolean(isActive),
      click: async () => {
        if (vpnEngine) await vpnEngine.disconnect().catch(() => {});
      },
    },
    { type: 'separator' },
    {
      label: 'Quit AegisVPN',
      click: async () => {
        isQuitting = true;
        if (vpnEngine) await vpnEngine.disconnect().catch(() => {});
        app.quit();
      },
    },
  ]);
  tray.setContextMenu(contextMenu);
}

function createTray() {
  try {
    const iconFile = process.platform === 'win32' ? 'icon.ico' : 'icon.png';
    const iconPath = path.join(__dirname, '..', '..', 'assets', iconFile);
    const img = nativeImage.createFromPath(iconPath);
    tray = new Tray(img.isEmpty() ? iconPath : img);
    updateTrayMenu();

    const restoreWindow = () => {
      if (mainWindow) {
        if (mainWindow.isMinimized()) mainWindow.restore();
        mainWindow.show();
        mainWindow.focus();
      }
    };
    tray.on('click', restoreWindow);
    tray.on('double-click', restoreWindow);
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
  ipcMain.handle('window:close', () => {
    hideToTray();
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

  ipcMain.handle('settings:update', async (_, partial) => {
    const updated = { ...loadSettings(), ...partial };
    saveSettings(updated);
    vpnEngine.updateSettings(updated);

    const shouldBeArmed = Boolean(updated.adBlock) && (Boolean(updated.adBlockAlwaysOn) || vpnEngine.state === 'CONNECTED' || vpnEngine.state === 'CONNECTING');
    if (shouldBeArmed) {
      await enableHostsAdBlock(app.getPath('userData')).then((r) => {
        vpnEngine.adBlockArmed = Boolean(r.active);
      }).catch(() => {});
    } else {
      await disableHostsAdBlock(true).catch(() => {});
      vpnEngine.adBlockArmed = false;
    }
    return updated;
  });

  ipcMain.handle('adblock:status', () => getAdBlockStatus(app.getPath('userData')));
  ipcMain.handle('adblock:refresh', async () => {
    const res = await refreshBlocklist(app.getPath('userData'));
    const s = loadSettings();
    if (s.adBlock && (s.adBlockAlwaysOn || vpnEngine.state === 'CONNECTED')) {
      await enableHostsAdBlock(app.getPath('userData')).catch(() => {});
    }
    vpnEngine.emitLog('security', `Updated Ad Blocker list (${res.count} domains from ${res.fetchedFeeds} feeds).`);
    return getAdBlockStatus(app.getPath('userData'));
  });

  ipcMain.handle('security:resetKillSwitch', async () => {
    await disableKillSwitch(app.getPath('userData'));
    await disableIpv6LeakBlock(app.getPath('userData'), true).catch(() => {});
    await disableHostsAdBlock(true).catch(() => {});
    vpnEngine.killSwitchArmed = false;
    vpnEngine.ipv6BlockArmed = false;
    vpnEngine.adBlockArmed = false;
    vpnEngine.emitLog('security', 'Emergency firewall reset completed — Kill Switch, IPv6 block & Ad Blocker cleared.');
    vpnEngine.emitStatus();
    return { ok: true };
  });

  ipcMain.handle('security:diagnostics', () => runSecurityDiagnostics());

  ipcMain.handle('security:previewOvpn', (_, server) => {
    const settings = loadSettings();
    const raw = resolveRawOvpnForServer(server);
    return sanitizeOvpnConfig(raw, {
      dnsMode: settings.dnsMode,
      blockOutsideDns: settings.blockOutsideDns,
      blockIpv6: settings.blockIpv6,
      windowsDriver: process.platform === 'win32' ? 'tap-windows6' : null,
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
    error: vpnEngine.lastError,
    killSwitchArmed: vpnEngine.killSwitchArmed,
  }));

  // Updater IPC
  ipcMain.handle('updater:getStatus', () => updater.status);
  ipcMain.handle('updater:check', () => updater.checkForUpdates());
  ipcMain.handle('updater:download', () => updater.downloadOrOpenUpdate());
  ipcMain.handle('updater:install', () => updater.quitAndInstall());
}

app.whenReady().then(async () => {
  await cleanupStaleIpv6Block(app.getPath('userData')).catch(() => {});
  const settings = loadSettings();
  vpnEngine = new VpnEngine(app);
  vpnEngine.updateSettings(settings);

  if (settings.adBlock && settings.adBlockAlwaysOn) {
    await enableHostsAdBlock(app.getPath('userData')).catch(() => {});
  } else {
    await disableHostsAdBlock(true).catch(() => {});
  }

  updater = new GitHubUpdater(app);
  updater.on('status', (st) => {
    mainWindow?.webContents.send('updater:status-changed', st);
  });

  vpnEngine.on('status', (data) => {
    mainWindow?.webContents.send('vpn:status-changed', data);
    updateTrayMenu(data);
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

  // Check for updates in the background shortly after launch
  setTimeout(() => {
    if (updater) {
      updater.checkForUpdates().catch(() => {});
    }
  }, 4000);
});

app.on('before-quit', async (e) => {
  const s = loadSettings();
  if (
    !isQuitting &&
    vpnEngine &&
    (vpnEngine.process || vpnEngine.killSwitchArmed || vpnEngine.ipv6BlockArmed || (vpnEngine.adBlockArmed && !s.adBlockAlwaysOn))
  ) {
    e.preventDefault();
    isQuitting = true;
    await vpnEngine.disconnect().catch(() => {});
    if (!s.adBlockAlwaysOn) {
      await disableHostsAdBlock(true).catch(() => {});
    }
    app.quit();
  }
});

app.on('window-all-closed', () => {
  // Keep background tray process alive unless explicitly quitting
  if (isQuitting) {
    app.quit();
  }
});
