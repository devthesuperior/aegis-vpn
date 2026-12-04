# AegisVPN

Windows OpenVPN desktop client built with Electron, bundled OpenVPN 2.5.10, and Wintun.

## What it does

- Aggregates public OpenVPN relays from `proxyfreeonly.com` and VPNGate with local caching and a built-in fallback list so server lookup still works if an upstream endpoint is down.
- Sanitizes every `.ovpn` profile before launch (`script-security 0`, strips external script/plugin hooks, enforces `remote-cert-tls server` and `auth-nocache`).
- Includes `block-outside-dns`, IPv6 leak blocking, selectable DNS presets (Cloudflare, Quad9, AdGuard), and a Windows Defender Firewall kill switch.
- Supports live TCP latency probing, 3-node failover on quick connect, auto-reconnect, custom `.ovpn` imports, and in-app updates via GitHub Releases.

## Install

Download the latest release from [Releases](https://github.com/devthesuperior/aegis-vpn/releases):

- **AegisVPN-Setup-1.0.0.exe** — Standard Windows installer with automatic in-app updates.
- **AegisVPN-1.0.0-Portable.exe** — Single-file portable build.

> Administrator rights are required when connecting or enabling the firewall kill switch so Windows allows creating the Wintun adapter and managing firewall rules. You can elevate directly from the titlebar inside the app.

## Build from source

```powershell
npm install
./scripts/fetch-openvpn.ps1
npm run test:unit
npm run build:all
```

## Releases

Bump `version` in `package.json`, commit, and push a tag (`git tag v1.0.1 && git push origin v1.0.1`). GitHub Actions builds the installer, portable binary, and `latest.yml` automatically.
