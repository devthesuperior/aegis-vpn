# AegisVPN

Desktop OpenVPN client for Windows and Linux with built-in leak protection and firewall kill switch.

## Features

- Live server list from `proxyfreeonly.com` and VPNGate with local caching and fallback nodes
- `.ovpn` profile sanitizer (`script-security 0`, strips external script/plugin hooks, enforces `remote-cert-tls server`)
- Bundled OpenVPN 2.5.10 + signed TAP-Windows6 adapter setup on Windows, and system OpenVPN on Linux
- DNS leak blocking, IPv6 firewall leak blocking, selectable DNS presets (Cloudflare, Quad9, AdGuard), and OS firewall kill switch
- Background system tray mode with quick disconnect (`Turn Off VPN`) and automatic in-app update notifications
- Live latency probing, automatic failover across top reachable nodes, and custom `.ovpn` import

## Download

Grab the latest build from [Releases](https://github.com/devthesuperior/aegis-vpn/releases):

- **Windows**: `AegisVPN-Setup-x.y.z.exe` (installer) or `AegisVPN-x.y.z-Portable.exe` (portable)
- **Linux**: `AegisVPN-x.y.z-amd64.deb` (Debian/Ubuntu) or `AegisVPN-x.y.z-x86_64.AppImage`

> **Windows SmartScreen note:** Windows binaries are unsigned open-source builds. If Windows Defender SmartScreen prompts on first launch, click **More info → Run anyway** (you can also verify the file against `SHA256SUMS.txt` attached to each release).

## Build

```bash
npm install
# Windows only:
./scripts/fetch-openvpn.ps1
npm run build:all    # Windows
npm run build:linux  # Linux
```
