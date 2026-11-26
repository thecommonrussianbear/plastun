package app.plastun.share

import app.plastun.vpn.SingBoxConfig
import org.json.JSONArray
import org.json.JSONObject

/**
 * What a computer needs to send all its traffic through the phone: a sing-box
 * config (TUN on the computer, everything to the phone over Shadowsocks-2022)
 * and installers for Debian/Ubuntu and Windows.
 *
 * The phone's address is not fixed (Android picks the hotspot subnet), so the
 * config holds __GATEWAY__ and the start scripts put in the computer's default
 * gateway, which on the phone's hotspot or USB tethering is the phone.
 */
object PcConfig {
    const val SING_BOX_VERSION = "1.14.4"
    const val GATEWAY = "__GATEWAY__"

    fun json(port: Int, key: String): String = JSONObject()
        .put("log", JSONObject().put("level", "warn"))
        .put(
            "inbounds",
            JSONArray().put(
                JSONObject()
                    .put("type", "tun").put("tag", "tun-in")
                    .put("address", JSONArray().put("172.19.0.1/30").put("fdfe:dcba:9876::1/126"))
                    .put("auto_route", true).put("strict_route", true)
                    .put("stack", "mixed"),
            ),
        )
        .put(
            "outbounds",
            JSONArray()
                .put(
                    JSONObject()
                        .put("type", "shadowsocks").put("tag", "phone")
                        .put("server", GATEWAY).put("server_port", port)
                        .put("method", SingBoxConfig.SHARE_METHOD).put("password", key),
                )
                .put(JSONObject().put("type", "direct").put("tag", "direct")),
        )
        .put(
            "route",
            JSONObject()
                .put(
                    "rules",
                    JSONArray()
                        // DNS too goes to the phone (it answers Russian names directly and
                        // the rest through Tor), even when the DNS server is the phone's
                        // own local address.
                        .put(JSONObject().put("port", 53).put("outbound", "phone"))
                        // The phone answers foreign names with fake addresses; fc00::/18
                        // counts as private, so without this IPv6 would try to go direct.
                        .put(
                            JSONObject()
                                .put("ip_cidr", JSONArray(SingBoxConfig.FAKEIP_RANGES))
                                .put("outbound", "phone"),
                        )
                        .put(JSONObject().put("ip_is_private", true).put("outbound", "direct")),
                )
                .put("final", "phone")
                .put("auto_detect_interface", true),
        )
        .toString(2)

    fun linuxScript(port: Int, key: String): String = """
#!/usr/bin/env bash
# Plastun: all traffic of this computer through the phone (Debian / Ubuntu).
# 1. Connect the computer to the phone's hotspot or USB tethering.
# 2. sudo bash plastun-linux.sh        (installs sing-box and the plastun service)
# 3. sudo systemctl start plastun      (stop: sudo systemctl stop plastun)
set -euo pipefail
[ "${'$'}(id -u)" = 0 ] || exec sudo bash "${'$'}0" "${'$'}@"

VER=$SING_BOX_VERSION
case "${'$'}(uname -m)" in
  x86_64) ARCH=amd64; SHA256=699a1b510aa4396b2176d32d1181920399ebf1e267835da6f3b598d0f7c24968 ;;
  aarch64) ARCH=arm64; SHA256=436441f76ee2f7fe21b5b2d426d3cb261a480455a704865789ad533e4273ec26 ;;
  armv7l) ARCH=armv7; SHA256=fd164ed45ebc784f657a3e1d0e0ad0f68afdcff864ee57122c2cfed3ddb80a00 ;;
  *) echo "unsupported architecture ${'$'}(uname -m)"; exit 1 ;;
esac
if ! /usr/local/bin/plastun-sing-box version 2>/dev/null | grep -q "${'$'}VER"; then
  echo "downloading sing-box ${'$'}VER…"
  tmp=${'$'}(mktemp -d)
  trap 'rm -rf "${'$'}tmp"' EXIT
  curl -fL --retry 3 "https://github.com/SagerNet/sing-box/releases/download/v${'$'}VER/sing-box-${'$'}VER-linux-${'$'}ARCH.tar.gz" -o "${'$'}tmp/archive"
  actual=${'$'}(sha256sum "${'$'}tmp/archive" | awk '{print ${'$'}1}')
  [ "${'$'}actual" = "${'$'}SHA256" ] || { echo "sing-box checksum mismatch"; exit 1; }
  tar xzf "${'$'}tmp/archive" -C "${'$'}tmp"
  install -m 755 "${'$'}tmp"/sing-box-*/sing-box /usr/local/bin/plastun-sing-box
  rm -rf "${'$'}tmp"
  trap - EXIT
fi

mkdir -p /etc/plastun
cat > /etc/plastun/config.template.json <<'PLASTUN_CONFIG'
${json(port, key)}
PLASTUN_CONFIG
chmod 600 /etc/plastun/config.template.json

cat > /usr/local/bin/plastun-start <<'PLASTUN_START'
#!/bin/sh
# The phone is the default gateway of the hotspot / USB tethering network.
set -e
gw=${'$'}(ip -4 route show default | awk '/default/ {print ${'$'}3; exit}')
[ -n "${'$'}gw" ] || { echo "no default gateway: connect to the phone's hotspot or USB tethering"; exit 1; }
umask 077
sed "s/$GATEWAY/${'$'}gw/" /etc/plastun/config.template.json > /run/plastun.json
exec /usr/local/bin/plastun-sing-box run -c /run/plastun.json
PLASTUN_START
chmod 755 /usr/local/bin/plastun-start

cat > /etc/systemd/system/plastun.service <<'PLASTUN_UNIT'
[Unit]
Description=Plastun: all traffic through the phone
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/plastun-start
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
PLASTUN_UNIT
systemctl daemon-reload

echo
echo "Plastun installed."
echo "  start:  sudo systemctl start plastun"
echo "  stop:   sudo systemctl stop plastun"
echo "  log:    journalctl -u plastun -f"
echo "Autostart is off on purpose: away from the phone the computer would have no internet."
""".trimStart()

    fun windowsScript(port: Int, key: String): String = """
# Plastun: all traffic of this computer through the phone (Windows 10/11).
# 1. Connect the computer to the phone's hotspot or USB tethering.
# 2. Right-click plastun-windows.ps1 -> "Run with PowerShell" (as administrator), or in an
#    administrator PowerShell:  powershell -ExecutionPolicy Bypass -File .\plastun-windows.ps1
# 3. Start: the "Plastun" shortcut on the desktop (stop: close its window).
#Requires -RunAsAdministrator
${'$'}ErrorActionPreference = 'Stop'
${'$'}ver = '$SING_BOX_VERSION'
${'$'}dir = Join-Path ${'$'}env:ProgramFiles 'Plastun'
New-Item -ItemType Directory -Force ${'$'}dir | Out-Null

if (-not [Environment]::Is64BitOperatingSystem) { throw 'Plastun requires a 64-bit version of Windows' }
${'$'}arch = if (${'$'}env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -or ${'$'}env:PROCESSOR_ARCHITEW6432 -eq 'ARM64') { 'arm64' } else { 'amd64' }
${'$'}expected = if (${'$'}arch -eq 'arm64') {
    '8cd0a4d0cd8cd480be5731ac31f17038969a42d12add9feb6e031fd43d85bbae'
} else {
    '99185d75d314a07dbba4a130c8ad986cbeb629a07927975636b341ca61f991df'
}
${'$'}exe = Join-Path ${'$'}dir 'sing-box.exe'
if (-not (Test-Path ${'$'}exe) -or -not ((& ${'$'}exe version) -match ${'$'}ver)) {
    Write-Host "downloading sing-box ${'$'}ver..."
    ${'$'}tmp = [Guid]::NewGuid().ToString('N')
    ${'$'}zip = Join-Path ${'$'}env:TEMP "plastun-${'$'}tmp.zip"
    ${'$'}unz = Join-Path ${'$'}env:TEMP "plastun-${'$'}tmp"
    try {
        Invoke-WebRequest "https://github.com/SagerNet/sing-box/releases/download/v${'$'}ver/sing-box-${'$'}ver-windows-${'$'}arch.zip" -OutFile ${'$'}zip -UseBasicParsing
        ${'$'}actual = (Get-FileHash ${'$'}zip -Algorithm SHA256).Hash.ToLowerInvariant()
        if (${'$'}actual -ne ${'$'}expected) { throw 'sing-box checksum mismatch' }
        Expand-Archive ${'$'}zip -DestinationPath ${'$'}unz
        Copy-Item (Join-Path ${'$'}unz "sing-box-${'$'}ver-windows-${'$'}arch\sing-box.exe") ${'$'}exe -Force
    } finally {
        Remove-Item ${'$'}zip -Force -ErrorAction SilentlyContinue
        Remove-Item ${'$'}unz -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# UTF-8 without BOM: sing-box does not accept a BOM in JSON.
${'$'}utf8 = New-Object System.Text.UTF8Encoding ${'$'}false
${'$'}config = @'
${json(port, key)}
'@
[IO.File]::WriteAllText((Join-Path ${'$'}dir 'config.template.json'), ${'$'}config, ${'$'}utf8)

${'$'}start = @'
# The phone is the default gateway of the hotspot / USB tethering network.
Push-Location -LiteralPath ${'$'}PSScriptRoot
try {
    ${'$'}gw = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Where-Object { ${'$'}_.NextHop -ne '0.0.0.0' } |
        Sort-Object RouteMetric | Select-Object -First 1).NextHop
    if (-not ${'$'}gw) { Write-Host 'No default gateway: connect to the phone hotspot or USB tethering'; Read-Host; exit 1 }
    ${'$'}utf8 = New-Object System.Text.UTF8Encoding ${'$'}false
    ${'$'}cfg = [IO.File]::ReadAllText((Join-Path ${'$'}PSScriptRoot 'config.template.json')).Replace('$GATEWAY', ${'$'}gw)
    [IO.File]::WriteAllText((Join-Path ${'$'}PSScriptRoot 'config.json'), ${'$'}cfg, ${'$'}utf8)
    Write-Host "Plastun: traffic goes through the phone ${'$'}gw. Close this window to stop."
    # Relative ASCII names avoid lossy native argument conversion in Windows PowerShell.
    & '.\sing-box.exe' run -c '.\config.json'
} finally {
    Pop-Location
}
'@
[IO.File]::WriteAllText((Join-Path ${'$'}dir 'plastun-start.ps1'), ${'$'}start, ${'$'}utf8)

# Desktop shortcut that starts Plastun as administrator (TUN needs it).
${'$'}shell = New-Object -ComObject WScript.Shell
${'$'}lnk = ${'$'}shell.CreateShortcut((Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'Plastun.lnk'))
${'$'}lnk.TargetPath = 'powershell.exe'
${'$'}lnk.Arguments = "-ExecutionPolicy Bypass -NoExit -File `"${'$'}dir\plastun-start.ps1`""
${'$'}lnk.WorkingDirectory = ${'$'}dir
${'$'}lnk.Save()
${'$'}bytes = [IO.File]::ReadAllBytes(${'$'}lnk.FullName); ${'$'}bytes[0x15] = ${'$'}bytes[0x15] -bor 0x20
[IO.File]::WriteAllBytes(${'$'}lnk.FullName, ${'$'}bytes)

Write-Host ''
Write-Host 'Plastun installed. Start it with the Plastun shortcut on the desktop; close its window to stop.'
""".trimStart()
}
