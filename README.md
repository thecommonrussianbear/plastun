<div align="center">
  <img src="debian/icons/128/plastun.png" width="96" alt="Plastun icon">
  <h1>Plastun</h1>
  <p><strong>Tor with built-in bridges and split routing</strong></p>
  <p>Android · Debian · Linux AppImage · Windows 11</p>
  <p><a href="#thank-you-to-the-creators-and-maintainers">Thank you</a> · <a href="#installation">Installation</a> · <a href="#configuration">Configuration</a> · <a href="#architecture">Architecture</a> · <a href="#building">Building</a></p>
</div>

Plastun brings Tor, sing-box, and lyrebird together in one app. By default, local network traffic and destinations matched by the Russian routing rules go directly, while other TCP traffic goes through Tor. Android uses the system VPN API. On Linux and Windows, choose between System Proxy and TUN.

## Thank you to the creators and maintainers

**Plastun is an integration layer built on years of work by other people. Thank you to every developer, maintainer, reviewer, translator, researcher, and infrastructure contributor behind the projects below.**

### Networking and censorship circumvention

| Project | Contribution to Plastun |
| --- | --- |
| [Tor](https://www.torproject.org/) | The Tor Project's anonymous TCP transport, bridge ecosystem, and GeoIP data. |
| [lyrebird](https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird) | obfs4, WebTunnel, Snowflake, and meek_lite pluggable transports. |
| [sing-box](https://github.com/SagerNet/sing-box) | TUN, routing, DNS, Shadowsocks, VLESS, and the Android libbox core. |
| [tor-android](https://github.com/guardianproject/tor-android) and [jtorctl](https://github.com/guardianproject/jtorctl) | Guardian Project's Android Tor service and control-port integration. |
| [gVisor](https://gvisor.dev/) | Userspace network stack used by the sing-box TUN build. |
| [uTLS](https://github.com/refraction-networking/utls) | TLS fingerprinting support used by VLESS REALITY connections. |
| [Shadowsocks](https://shadowsocks.org/) | The Shadowsocks 2022 protocol used for authenticated phone-to-computer sharing. |
| [Xray](https://github.com/XTLS/Xray-core) | VLESS and REALITY protocol work used by compatible whitelist configurations. |

### Bridges, routing rules, and public data

| Project | Contribution to Plastun |
| --- | --- |
| [vpn-configs-for-russia](https://github.com/igareck/vpn-configs-for-russia) | Public Tor bridge lists and VLESS whitelist configurations maintained by the igareck project. |
| [russia-v2ray-rules-dat](https://github.com/runetfreedom/russia-v2ray-rules-dat) | Russian GeoIP and Geosite rule-sets maintained by Runet Freedom. |
| [Tor network-health GeoIP data](https://tpo.pages.torproject.net/network-health/metrics/geoip-data/) | IPv4 and IPv6 country data used by Tor. |
| [jsDelivr](https://www.jsdelivr.com/), [Githack](https://raw.githack.com/), and [Codeberg](https://codeberg.org/) | Additional public mirrors that improve resource availability. |

### Interfaces, platforms, and build tools

| Project | Contribution to Plastun |
| --- | --- |
| [Android Open Source Project](https://source.android.com/) | Android, the VPN Service API, SDK, and NDK. |
| [Kotlin](https://kotlinlang.org/) and [Kotlin coroutines](https://kotlinlang.org/docs/coroutines-overview.html) | Android application code and structured background work. |
| [Jetpack Compose](https://developer.android.com/compose) and [Material 3](https://m3.material.io/) | Android interface foundation and design system. |
| [Go](https://go.dev/) and [SagerNet's gomobile fork](https://github.com/sagernet/gomobile) | Native components and Android bindings. |
| [Python](https://www.python.org/) | Desktop clients, resource management, packaging, and tests. |
| [Debian](https://www.debian.org/) and [systemd](https://systemd.io/) | Debian packaging, bundled dependencies, services, and timers. |
| [AppImage](https://appimage.org/), [Squashfs](https://github.com/plougher/squashfs-tools), and [patchelf](https://github.com/NixOS/patchelf) | Portable Linux packaging and runtime relocation. |
| [PyInstaller](https://pyinstaller.org/) | Standalone Linux and Windows desktop executables. |
| [Pillow](https://python-pillow.org/) and [windows-curses](https://github.com/zephyrproject-rtos/windows-curses) | Windows packaging support and the terminal interface. |
| [Gradle](https://gradle.org/) and [OpenJDK](https://openjdk.org/) | Android builds and the Java toolchain. |
| [JUnit](https://junit.org/) and [JSON-java](https://github.com/stleary/JSON-java) | Regression tests and reference JSON behavior. |
| [Bash](https://www.gnu.org/software/bash/), [Git](https://git-scm.com/), and [curl](https://curl.se/) | Reproducible build, download, and packaging scripts. |

The packages also include the copyright and license notices required by bundled third-party components. Their licenses remain with their respective projects.

## Mobile · Android

<p align="center">
  <img src="docs/screenshots/android-tour.gif" width="360" alt="Android walkthrough showing Network, Resources, Apps, Journal, and Settings">
</p>

The five current Android tabs, captured in an emulator during UI testing: Network, Resources, Apps, Journal, and Settings. The journal entries are synthetic test events. [View the full-resolution Network screenshot](docs/screenshots/android.png).

## Desktop · Linux AppImage

<p align="center">
  <img src="docs/screenshots/linux-tour.gif" width="840" alt="Linux terminal walkthrough showing Network, Resources, Journal, and Settings">
</p>

The four current desktop tabs, captured in a real terminal: Network, Resources, Journal, and Settings. [View the full-resolution Network screenshot](docs/screenshots/linux.png).

## Installation

Download builds from **Releases**. Each release includes `SHA256SUMS.release` so you can verify the files you download.

| Platform | Format | Getting started |
| --- | --- | --- |
| **Android 8.0+** · ARM64, ARMv7 | APK | Install the signed APK, open Plastun, and grant VPN permission. |
| **Debian 13** · x86-64 | DEB | Run `sudo apt install ./plastun_<version>_amd64.deb`, then launch `plastun`. |
| **Linux** · x86-64, glibc 2.41+ | AppImage | Make the file executable with `chmod +x` and run it. If FUSE is unavailable, use `--appimage-extract-and-run`. |
| **Windows 11** · x64 | Portable EXE | Run the EXE from a writable folder. Run it as administrator to use TUN. |

In the desktop interface, press `Enter` to connect or disconnect, `M` to switch modes, and `1`–`4` to switch tabs. On Debian, systemd manages the connection, so `Q` closes the interface and leaves the connection running. In the AppImage and EXE, `Q` also disconnects.

**System Proxy** listens on `127.0.0.1:12334` for HTTP and SOCKS5. On Linux, automatic configuration uses GSettings and a user D-Bus session. On Windows, it uses the current user's proxy settings. Under i3, you can configure apps that do not use GSettings to connect to this address manually. **TUN** changes system routes and requires elevated privileges. To use it with the AppImage, run the file with `sudo`.

Tor carries TCP traffic. Plastun rejects QUIC for destinations routed through Tor so apps can fall back to TCP. Other UDP traffic goes directly by default; **Strict UDP** rejects it instead. **LAN access** controls whether private and local addresses may bypass Tor. On Android, an app set to **TOR** sends external TCP through Tor, including Russian destinations, while its UDP is rejected. **DIRECT** bypasses the VPN entirely, and **BLOCK** rejects both traffic and DNS before DNS hijacking. Desktop TUN supports the same `block` process rule. Desktop TUN behavior after a crash has yet to be verified in end-to-end testing.

## Configuration

- **Android.** Resources shows downloaded data and updates it on demand. Apps contains per-app routing rules. Settings contains custom bridges, anti-DPI and whitelist options, strict UDP, LAN access, captive-portal login bypass, adaptive bridge ordering, computer sharing, resource sources, and system information. Adaptive ordering uses recent bridge measurements and recorded Tor bootstrap outcomes. **Сменить выходную ноду** sends `SIGNAL NEWNYM`; Tor does not guarantee a different exit IP. For system-level fail-closed behavior, open Android's VPN settings from Settings and enable **Always-on VPN** together with **Block connections without VPN**.
- **DEB.** In the Resources tab, press `U` to download updates or `E` to configure mirrors. System Proxy reads `${XDG_CONFIG_HOME:-~/.config}/plastun/sources.json`. TUN reads `/etc/plastun/sources.json`.
- **AppImage and EXE.** Settings and downloaded data are stored in `plastun-data` next to the executable. The AppImage uses a separate `plastun-system-data` directory when run as root. Press `E` to open settings or `U` to download updates.

Example desktop configuration:

```json
{
  "anti_dpi": true,
  "whitelist": false,
  "custom_only": false,
  "obfuscated_only": false,
  "adaptive_bridges": true,
  "strict_udp": false,
  "allow_lan": true,
  "direct_domains": ["example.org", "пример.рф"],
  "exit_country": "",
  "applications": {
    "/usr/bin/example": "block"
  },
  "mirrors": {
    "bridges.txt": ["https://mirror.example.net/tor/bridges.txt"]
  }
}
```

List mirror URLs in order of preference or leave `mirrors` empty to use the built-in sources. Downloads that fail validation leave the existing data in place. Routing settings and updated resources take effect when you reconnect.

Existing settings and update history are read strictly before any write or core policy update. Invalid known values are not silently replaced with defaults, and a damaged file is left untouched; unknown fields remain forward-compatible. Generated Linux and Windows computer-sharing installers also verify a pinned SHA-256 for the sing-box archive before unpacking or installing it.

### Direct domains

Add a domain such as `example.org` to route it and its subdomains directly. Use bare hostnames. Internationalized domains are supported. Applications explicitly assigned to Tor or Block keep their existing routing policy.

- **Android.** Open **Settings → Защита и маршрутизация → Прямые домены**. Enter one domain per line and press **Сохранить домены**.
- **Debian, AppImage and Windows.** Open Settings, press `E`, and fill the `direct_domains` array in `sources.json`. Reconnect to apply the new rules. On Debian the editor opens the configuration for the selected mode.

Remove all entries or use an empty array to clear your direct-domain rules.

### Tor exit country

On Android, open **Настройки → Страна выхода Tor**. On Debian, AppImage and Windows, press `E` in Settings and set `exit_country` in `sources.json` to a two-letter country code such as `"de"`. Use an empty string for automatic selection. The new country applies on reconnect. Automatic mode keeps the default RU and BY exclusions. Selecting one of those countries explicitly allows Tor to use exits there.

On Android, tap **Сменить выходную ноду** on the Network tab when connected. On desktop, press `N` on the Network tab. Debian TUN uses sudo to access the system Tor instance. Tor is asked for a fresh circuit for new connections and may pick the same exit IP. A country with few eligible exits can reduce speed or make some destinations unavailable. Direct traffic keeps its existing route.

### Adaptive bridges

Android, Debian, AppImage and Windows can check downloaded bridges while Tor is connected. An isolated Tor process tests one bridge at a time. Its configuration, control socket and SOCKS listener are separate from the main connection. The check times a small download through Tor and remembers recent results locally. Android keeps separate results for Wi-Fi and mobile data. Desktop builds group results by local network and transport settings. Previously successful bridges are preferred at the next connection, and repeated successes take priority over a single fast download. Custom bridges keep their order and are excluded from background tests.

Short requests through the main Tor instance check whether it can still carry traffic after bootstrap. Three consecutive failed checks can advance to another permitted bridge set. This recovery can interrupt existing connections. Measuring a candidate leaves existing connections with the main Tor instance. The app pauses checks when it detects that the network is unavailable. When adaptive ordering is off, startup bridge fallback remains active.

The checks run through Tor with small requests to the Tor Project and Example Domain. The candidate downloads a fixed 57,609-byte image from this project's GitHub repository. These requests use no browsing data. To turn both checks off, disable adaptive bridge ordering on Android or set `"adaptive_bridges": false` in desktop `sources.json` and reconnect.

## Architecture

| Layer | Location | Responsibility |
| --- | --- | --- |
| Shared policy | [`shared/policy.json`](shared/policy.json) | DNS settings, direct-routing domain suffixes, defaults, and the resource and mirror catalog. |
| Android | [`app/`](app/) | Compose UI, Android VPN lifecycle, per-app rules, and startup of embedded components. |
| Desktop core | [`debian/run`](debian/run), [`debian/resources.py`](debian/resources.py) | sing-box and Tor configuration, resource downloads, and validation. |
| Platform adapters | [`debian/`](debian/), [`portable/`](portable/), [`windows/`](windows/) | Debian systemd integration, the terminal client shared by AppImage and EXE, and OS-specific proxy and process management. |
| Packaging | [`scripts/stage-desktop.py`](scripts/stage-desktop.py), [`appimage/`](appimage/), [`windows/`](windows/) | Shared desktop package contents and platform-specific builders. |

After editing the catalog, run `python3 scripts/shared-policy.py` and commit the generated files with the change. Run the same command with `--check` to verify that the generated files are current. When changing the order of sing-box rules, test Android and desktop separately.

## Building

The **Build** workflow produces the APK, DEB, AppImage, and EXE. Download the results from the workflow run's artifacts. To publish all four packages in one release, run **Build** manually with a new version number in `X.Y.Z` format. Configure Android signing with the `PLASTUN_KEYSTORE_BASE64`, `PLASTUN_KEYSTORE_PASSWORD`, `PLASTUN_KEY_ALIAS`, and `PLASTUN_KEY_PASSWORD` secrets. A debug build is available without a release signing key.

### Prerequisites

Use a writable copy of the source tree. Build commands below run from its root. The first build needs internet access to download toolchain dependencies, native components, and starter resources.

| Target | Build host | Required tools |
| --- | --- | --- |
| Android APK | Linux with Bash | JDK 17, Go 1.25.x, Python 3, Git, curl, unzip, Android SDK Command-Line Tools, Android SDK Platform 37.2, Platform-Tools, and NDK `28.2.13676358`. The Gradle wrapper downloads Gradle. |
| Debian DEB | Debian 13 amd64 | Go 1.25.x, Python 3, Git, curl, Debian packaging tools, and the Tor packages from Debian's APT repositories. |
| Linux AppImage | Debian 13 amd64 | The DEB build above, plus Python 3.13 with its shared library, PyInstaller 6.16.0, `mksquashfs`, and `patchelf`. |
| Windows EXE | Windows 11 x64 | Git for Windows with Git Bash and its GNU utilities, Python 3.12 x64, Go 1.25.x, and the Python packages listed below. |

### Install Go on Linux

If Go 1.25.x is already on your PATH, skip this step. On Debian or Ubuntu x86-64, install the official Go archive in your user directory:

```sh
sudo apt update
sudo apt install ca-certificates curl
(
  set -eu
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  cd "$tmp"
  archive=go1.25.11.linux-amd64.tar.gz
  curl -fsSLO "https://go.dev/dl/$archive"
  printf '%s  %s\n' 34f14304e856893f4ba30c2cacfe93906e9de7915c5f6aaaf3a81cdccd7ba30b "$archive" | sha256sum -c -
  mkdir -p "$HOME/.local/opt"
  mkdir "$HOME/.local/opt/go1.25.11"
  tar -xzf "$archive" --strip-components=1 -C "$HOME/.local/opt/go1.25.11"
)
export PATH="$HOME/.local/opt/go1.25.11/bin:$PATH"
go version
```

Keep the same terminal open for the build or add the PATH line to your shell profile. For a different host architecture, use the matching archive and checksum from the [official downloads page](https://go.dev/dl/).

### Android APK

On Debian, install the host tools:

```sh
sudo apt update
sudo apt install ca-certificates curl git openjdk-17-jdk python3 unzip
```

If you already have the Android SDK, set `ANDROID_HOME` to its directory. For a fresh command-line setup, download the Linux **Command line tools only** ZIP from the [Android Studio download page](https://developer.android.com/studio#command-tools), verify its published SHA-256, and unpack it as follows. Run this once for a new SDK and replace the example ZIP filename with the name of your download.

```sh
export ANDROID_HOME="$HOME/Android/Sdk"
command_tools_zip="$HOME/Downloads/cmdline-tools-linux.zip"
(
  set -eu
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  unzip -q "$command_tools_zip" -d "$tmp"
  mkdir -p "$ANDROID_HOME/cmdline-tools"
  mv -T -n "$tmp/cmdline-tools" "$ANDROID_HOME/cmdline-tools/latest"
)
```

In Android Studio's **SDK Manager → SDK Platforms → Show Package Details**, select **Android SDK Platform 37.2**, as specified by [`app/build.gradle.kts`](app/build.gradle.kts). For a command-line-only setup, use `sdkmanager --list --channel=3` to find the package ID for that platform and install it with `sdkmanager --install --channel=3 "<package-id>"`. The channel option also lists preview packages if the platform is not yet available on the stable channel. Install Android SDK Build-Tools as requested by the Android Gradle Plugin. Set `JAVA_HOME` to JDK 17 if your system defaults to another JDK, then install Platform-Tools and the pinned NDK:

```sh
sdkmanager="$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager"
"$sdkmanager" --licenses
"$sdkmanager" --install "platform-tools" "ndk;28.2.13676358"
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/28.2.13676358"

bash scripts/fetch-bundled-resources.sh
bash native/build-lyrebird.sh
bash native/build-libbox.sh
./gradlew :app:testDebugUnitTest :app:lintDebug :app:assembleDebug
```

The APK is written to `app/build/outputs/apk/debug/`.

### Debian DEB and Linux AppImage

Use the standard Debian 13 repositories, including security updates, so APT can download `tor` and `tor-geoipdb`. Install the same build dependencies as CI:

```sh
sudo apt update
sudo apt install --no-install-recommends \
  ca-certificates curl git python3 python3-venv libpython3.13 tor \
  xz-utils binutils squashfs-tools patchelf libglib2.0-bin gsettings-desktop-schemas

bash native/build-linux.sh
bash scripts/fetch-debian-tor.sh
bash scripts/fetch-bundled-resources.sh --debian
PYTHONPATH=debian python3 -m unittest discover -s debian/tests
python3 debian/run --check-build
bash scripts/build-deb.sh
```

The DEB is written to `dist/`. To build the AppImage, leave exactly one DEB in that directory and install PyInstaller into a virtual environment:

```sh
python3 -m venv build/appimage-venv
build/appimage-venv/bin/python -m pip install pyinstaller==6.16.0
build/appimage-venv/bin/python appimage/build.py 0.1.0-dev
```

The AppImage is written to `dist/`. The build verifies that it can run without FUSE.

### Windows portable EXE

In **PowerShell** on Windows x64, install Git for Windows, Python, and Go:

```powershell
winget install --id Git.Git --exact --source winget
winget install --id Python.Python.3.12 --exact --architecture x64 --source winget
winget install --id GoLang.Go --exact --version 1.25.11 --architecture x64 --source winget
```

If the pinned Go version is unavailable in WinGet, install the Windows x86-64 MSI for Go 1.25.x from the [official downloads page](https://go.dev/dl/). Open a new **Git Bash** window so it picks up the installed tools, then run:

```sh
git --version
python --version
go version
python -m venv build/windows-venv
build/windows-venv/Scripts/python.exe -m pip install \
  pyinstaller==6.16.0 windows-curses==2.4.1 Pillow==11.3.0

bash native/build-windows.sh
PYTHON=python bash scripts/fetch-bundled-resources.sh --debian
build/windows-venv/Scripts/python.exe windows/build.py
```

The executable is written to `dist/windows/Plastun.exe`.

See [`native/versions.env`](native/versions.env) for the sing-box and lyrebird versions. Packages include license notices for bundled third-party components.
