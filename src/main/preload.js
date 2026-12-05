const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('aegis', {
  // Window controls
  windowMinimize: () => ipcRenderer.invoke('window:minimize'),
  windowMaximize: () => ipcRenderer.invoke('window:maximize'),
  windowClose: () => ipcRenderer.invoke('window:close'),

  // Environment & Security
  getSystemInfo: () => ipcRenderer.invoke('system:info'),
  relaunchAsAdmin: () => ipcRenderer.invoke('system:relaunchAdmin'),
  getSettings: () => ipcRenderer.invoke('settings:get'),
  updateSettings: (settings) => ipcRenderer.invoke('settings:update', settings),
  emergencyResetKillSwitch: () => ipcRenderer.invoke('security:resetKillSwitch'),
  runDiagnostics: () => ipcRenderer.invoke('security:diagnostics'),
  previewSanitizedConfig: (server) => ipcRenderer.invoke('security:previewOvpn', server),
  getAdBlockStatus: () => ipcRenderer.invoke('adblock:status'),
  refreshAdBlockList: () => ipcRenderer.invoke('adblock:refresh'),

  // Servers & Custom Profiles
  fetchServers: (opts) => ipcRenderer.invoke('servers:fetch', opts),
  probeServers: (servers) => ipcRenderer.invoke('servers:probe', servers),
  probeSingleServer: (server) => ipcRenderer.invoke('servers:probeOne', server),
  importCustomOvpn: () => ipcRenderer.invoke('servers:importOvpn'),
  removeCustomServer: (id) => ipcRenderer.invoke('servers:removeCustom', id),

  // VPN Control
  connectVpn: (server, settings) => ipcRenderer.invoke('vpn:connect', server, settings),
  connectWithFailover: (candidates, settings) => ipcRenderer.invoke('vpn:connectFailover', candidates, settings),
  disconnectVpn: () => ipcRenderer.invoke('vpn:disconnect'),
  getVpnStatus: () => ipcRenderer.invoke('vpn:status'),

  // Updates
  getUpdaterStatus: () => ipcRenderer.invoke('updater:getStatus'),
  checkForUpdates: () => ipcRenderer.invoke('updater:check'),
  downloadUpdate: () => ipcRenderer.invoke('updater:download'),
  installUpdate: () => ipcRenderer.invoke('updater:install'),

  // Events
  onVpnStatus: (cb) => {
    const handler = (_, data) => cb(data);
    ipcRenderer.on('vpn:status-changed', handler);
    return () => ipcRenderer.removeListener('vpn:status-changed', handler);
  },
  onVpnTraffic: (cb) => {
    const handler = (_, data) => cb(data);
    ipcRenderer.on('vpn:traffic', handler);
    return () => ipcRenderer.removeListener('vpn:traffic', handler);
  },
  onVpnLog: (cb) => {
    const handler = (_, data) => cb(data);
    ipcRenderer.on('vpn:log', handler);
    return () => ipcRenderer.removeListener('vpn:log', handler);
  },
  onProbeProgress: (cb) => {
    const handler = (_, data) => cb(data);
    ipcRenderer.on('servers:probe-progress', handler);
    return () => ipcRenderer.removeListener('servers:probe-progress', handler);
  },
  onUpdaterStatus: (cb) => {
    const handler = (_, data) => cb(data);
    ipcRenderer.on('updater:status-changed', handler);
    return () => ipcRenderer.removeListener('updater:status-changed', handler);
  },
});
