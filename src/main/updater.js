const EventEmitter = require('events');
const { shell } = require('electron');

const GITHUB_OWNER = 'devthesuperior';
const GITHUB_REPO = 'aegis-vpn';

let autoUpdater = null;
try {
  ({ autoUpdater } = require('electron-updater'));
} catch {
  autoUpdater = null;
}

function compareSemver(a, b) {
  const pa = String(a || '0.0.0').replace(/^v/i, '').split(/[-+]/)[0].split('.').map(Number);
  const pb = String(b || '0.0.0').replace(/^v/i, '').split(/[-+]/)[0].split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    const da = pa[i] || 0;
    const db = pb[i] || 0;
    if (da > db) return 1;
    if (da < db) return -1;
  }
  return 0;
}

class GitHubUpdater extends EventEmitter {
  constructor(app) {
    super();
    this.app = app;
    this.status = {
      state: 'idle', // idle | checking | available | up-to-date | downloading | downloaded | error
      currentVersion: app.getVersion(),
      latestVersion: null,
      releaseNotes: '',
      releaseUrl: null,
      downloadUrl: null,
      progress: 0,
      isPortable: Boolean(process.env.PORTABLE_EXECUTABLE_FILE),
      isAppImage: Boolean(process.env.APPIMAGE),
      platform: process.platform,
      isPackaged: app.isPackaged,
      canAutoInstall: this.canUseNativeUpdater(),
      message: '',
    };
    this.wireAutoUpdater();
  }

  canUseNativeUpdater() {
    if (!autoUpdater || !this.app.isPackaged) return false;
    if (process.platform === 'win32') return !process.env.PORTABLE_EXECUTABLE_FILE;
    if (process.platform === 'linux') return Boolean(process.env.APPIMAGE);
    return false;
  }

  emitStatus(patch = {}) {
    this.status = {
      ...this.status,
      canAutoInstall: this.canUseNativeUpdater(),
      ...patch,
    };
    this.emit('status', this.status);
    return this.status;
  }

  wireAutoUpdater() {
    if (!autoUpdater) return;
    autoUpdater.autoDownload = false;
    autoUpdater.autoInstallOnAppQuit = true;

    autoUpdater.on('checking-for-update', () => {
      this.emitStatus({ state: 'checking', message: 'Checking for updates...' });
    });

    autoUpdater.on('update-available', (info) => {
      const notes = Array.isArray(info.releaseNotes)
        ? info.releaseNotes.map((n) => n.note || '').join('\n')
        : String(info.releaseNotes || '');
      this.emitStatus({
        state: 'available',
        latestVersion: info.version,
        releaseNotes: notes,
        releaseUrl: `https://github.com/${GITHUB_OWNER}/${GITHUB_REPO}/releases/tag/v${info.version}`,
        message: `Update v${info.version} is available.`,
      });
    });

    autoUpdater.on('update-not-available', (info) => {
      this.emitStatus({
        state: 'up-to-date',
        latestVersion: info?.version || this.app.getVersion(),
        message: `You are running the latest version (v${this.app.getVersion()}).`,
      });
    });

    autoUpdater.on('download-progress', (prog) => {
      this.emitStatus({
        state: 'downloading',
        progress: Math.round(prog.percent || 0),
        message: `Downloading update: ${Math.round(prog.percent || 0)}%`,
      });
    });

    autoUpdater.on('update-downloaded', (info) => {
      this.emitStatus({
        state: 'downloaded',
        progress: 100,
        latestVersion: info.version,
        message: `Update v${info.version} is ready to install.`,
      });
    });

    autoUpdater.on('error', (err) => {
      this.emitStatus({
        state: 'error',
        message: `Update check failed: ${err?.message || err}`,
      });
    });
  }

  async checkForUpdates() {
    if (this.canUseNativeUpdater()) {
      autoUpdater.setFeedURL({
        provider: 'github',
        owner: GITHUB_OWNER,
        repo: GITHUB_REPO,
      });
      await autoUpdater.checkForUpdates();
      return this.status;
    }

    this.emitStatus({ state: 'checking', message: 'Checking for updates...' });
    try {
      const apiUrl = `https://api.github.com/repos/${GITHUB_OWNER}/${GITHUB_REPO}/releases/latest`;
      const res = await fetch(apiUrl, {
        headers: {
          'User-Agent': 'AegisVPN/1.4',
          Accept: 'application/vnd.github+json',
        },
        signal: AbortSignal.timeout(10000),
      });
      if (res.status === 404) {
        return this.emitStatus({
          state: 'up-to-date',
          latestVersion: this.app.getVersion(),
          message: `You are running the latest version (v${this.app.getVersion()}).`,
        });
      }
      if (!res.ok) throw new Error(`HTTP ${res.status}`);

      const rel = await res.json();
      const latestVer = String(rel.tag_name || '').replace(/^v/i, '');
      const assets = Array.isArray(rel.assets) ? rel.assets : [];
      const exeAsset =
        process.platform === 'linux'
          ? assets.find((a) => /\.deb$/i.test(a.name)) ||
            assets.find((a) => /\.AppImage$/i.test(a.name))
          : assets.find((a) => /Setup.*\.exe$/i.test(a.name)) ||
            assets.find((a) => /\.exe$/i.test(a.name));

      if (compareSemver(latestVer, this.app.getVersion()) > 0) {
        return this.emitStatus({
          state: 'available',
          latestVersion: latestVer,
          releaseNotes: rel.body || '',
          releaseUrl: rel.html_url,
          downloadUrl: exeAsset?.browser_download_url || rel.html_url,
          message: `Update v${latestVer} is available.`,
        });
      }
      return this.emitStatus({
        state: 'up-to-date',
        latestVersion: latestVer || this.app.getVersion(),
        releaseUrl: rel.html_url,
        message: `You are running the latest version (v${this.app.getVersion()}).`,
      });
    } catch (err) {
      return this.emitStatus({
        state: 'error',
        message: `Update check failed: ${err.message}`,
      });
    }
  }

  async downloadOrOpenUpdate() {
    if (this.canUseNativeUpdater() && this.status.state === 'available') {
      await autoUpdater.downloadUpdate();
      return { ok: true, mode: 'native' };
    }
    const target = this.status.downloadUrl || this.status.releaseUrl;
    if (target) {
      await shell.openExternal(target);
      return { ok: true, mode: 'browser' };
    }
    return { ok: false };
  }

  quitAndInstall() {
    if (this.canUseNativeUpdater() && this.status.state === 'downloaded') {
      autoUpdater.quitAndInstall(false, true);
      return true;
    }
    return false;
  }
}

module.exports = { GitHubUpdater, compareSemver };
