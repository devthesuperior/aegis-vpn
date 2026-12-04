$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$tmp = Join-Path $root "tools\msi-tmp"
$bin = Join-Path $root "resources\bin"

New-Item -ItemType Directory -Force -Path $tmp, $bin | Out-Null

$msiUrl = "https://build.openvpn.net/downloads/releases/OpenVPN-2.5.10-I601-amd64.msi"
$msiPath = Join-Path $tmp "openvpn25.msi"
Write-Host "Downloading OpenVPN 2.5.10..."
Invoke-WebRequest -Uri $msiUrl -OutFile $msiPath -UseBasicParsing -TimeoutSec 90

$extractDir = Join-Path $tmp "extracted"
$p = Start-Process msiexec.exe -ArgumentList "/a `"$msiPath`" /qn TARGETDIR=`"$extractDir`"" -Wait -PassThru
if ($p.ExitCode -ne 0) { throw "msiexec failed with $($p.ExitCode)" }

$extBin = Join-Path $extractDir "OpenVPN\bin"
Copy-Item "$extBin\openvpn.exe","$extBin\libcrypto*.dll","$extBin\libssl*.dll","$extBin\libpkcs11*.dll","$extBin\vcruntime140.dll","$extBin\tapctl.exe" $bin -Force -ErrorAction SilentlyContinue

$wintunZip = Join-Path $tmp "wintun.zip"
Write-Host "Downloading Wintun 0.14.1..."
Invoke-WebRequest -Uri "https://www.wintun.net/builds/wintun-0.14.1.zip" -OutFile $wintunZip -UseBasicParsing -TimeoutSec 60
Expand-Archive -Path $wintunZip -DestinationPath (Join-Path $tmp "wintun") -Force
Copy-Item (Join-Path $tmp "wintun\wintun\bin\amd64\wintun.dll") $bin -Force

Remove-Item $tmp -Recurse -Force
Write-Host "OpenVPN + Wintun ready in $bin"
