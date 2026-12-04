# AegisVPN

Cross-platform (Windows & Linux) OpenVPN desktop client built with Electron.

## What it does

- Aggregates public OpenVPN relays from `proxyfreeonly.com` and VPNGate with local caching and a built-in fallback list so server lookup still works if an upstream endpoint is down.
- Sanitizes every `.ovpn` profile before launch (`script-security 0`, strips external script/plugin hooks, enforces `remote-cert-tls server` and `auth-nocache`).
- Includes DNS leak protection (`block-outside-dns` on Windows + hardened DNS overrides), IPv6 leak blocking, selectable DNS presets (Cloudflare, Quad9, AdGuard), and an OS firewall kill switch (Windows Defender Firewall / Linux `iptables`).
- Supports live TCP latency probing, 3-node failover on quick connect, auto-reconnect, custom `.ovpn` imports, and in-app updates via GitHub Releases.

## Install

Download from [Releases](https://github.com/devthesuperior/aegis-vpn/releases):

### Windows (x64)
- **AegisVPN-Setup-x.y.z.exe** — Standard Windows installer with automatic in-app updates (bundles OpenVPN 2.5.10 + Wintun).
- **AegisVPN-x.y.z-Portable.exe** — Single-file portable build.

### Linux (x64)
- **AegisVPN-x.y.z-amd64.deb** — Debian / Ubuntu / Mint / Pop!_OS package (`sudo apt install ./AegisVPN-x.y.z-amd64.deb`, automatically pulls `openvpn` and `iptables`).
- **AegisVPN-x.y.z-x86_64.AppImage** — Universal Linux AppImage with automatic in-app updates (make sure `openvpn` is installed: `sudo apt install openvpn` or `sudo pacman -S openvpn`).

> Connecting or enabling the firewall kill switch requires elevated privileges (UAC on Windows, `pkexec` / `sudo` on Linux). You can elevate directly from the titlebar inside the app.

## Build from source

```bash
npm install
# On Windows only:
./scripts/fetch-openvpn.ps1
npm run test:unit
npm run build:all    # Windows (NSIS + Portable)
npm run build:linux  # Linux (AppImage + DEB)
```

## Releases

Bump `version` in `package.json`, commit, and push a tag (`git tag v1.1.0 && git push origin v1.1.0`). GitHub Actions builds both Windows and Linux packages and attaches them to the release.
