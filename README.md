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
| [zieng2/wl](https://github.com/zieng2/wl) | Additional public VLESS whitelist subscription. |
| [russia-v2ray-rules-dat](https://github.com/runetfreedom/russia-v2ray-rules-dat) | Russian GeoIP and Geosite rule-sets maintained by Runet Freedom. |
| [russia-v2ray-rules-srs](https://github.com/JaJaBiX/russia-v2ray-rules-srs) | Backup publication of the Runet Freedom rule-sets. |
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

The default profile splits routes. Russian routes and explicit direct domains can use the physical network. QUIC to Tor destinations is blocked so clients can retry over TCP. **Strict UDP** blocks the UDP that would otherwise fall through to a direct route. **LAN access** controls access to local destinations. On Android, **TOR** sends an app's external TCP through Tor. System DNS is shared in the split profile, so an app's Russian DNS queries can still reach the direct resolver. **DIRECT** excludes an app from the Android VPN. **BLOCK** is evaluated before DNS interception for traffic attributed to the app or desktop process. Use **Strict privacy** for a tunnel-wide DNS policy.

## Configuration

- **Android.** Resources shows downloaded data and updates it on demand. Apps contains per-app routing rules. Settings contains custom bridges, anti-DPI and whitelist options, strict UDP, LAN access, captive-portal login bypass, adaptive bridge ordering, computer sharing, resource sources, and system information. Adaptive ordering uses recent bridge measurements and recorded Tor bootstrap outcomes. **Сменить выходную ноду** requests a new circuit and checks the observed Tor IP and country. For system-level fail-closed behavior, open Android's VPN settings from Settings and enable **Always-on VPN** together with **Block connections without VPN**.
- **DEB.** In the Resources tab, press `U` to download updates or `E` to configure mirrors. System Proxy reads `${XDG_CONFIG_HOME:-~/.config}/plastun/sources.json`. TUN reads `/etc/plastun/sources.json`.
- **AppImage and EXE.** Settings and downloaded data are stored in `plastun-data` next to the executable. The AppImage uses a separate `plastun-system-data` directory when run as root. Press `4` for settings, `E` for mirrors or `U` to download updates.

All builds combine the default VLESS subscriptions from igareck and zieng2 for whitelist mode. Bridge lists from igareck can also be fetched from Gitea, Bitbucket and SourceHut. Each part is fetched from its first working mirror. JaJaBiX is an additional fallback for the RunetFreedom rule-sets. The Tor Project bridge website and Telegram bot provide lines you can enter under custom bridges.

### Desktop settings controls

On Windows, AppImage and Debian press **4 → Настройки**. Select a field with ↑/↓, Tab or Shift+Tab. Page Up and Page Down move through longer lists. A click activates a row in terminals with mouse support.

- **Switches** — press Enter or Space to change a value. Change **Подключение** (TUN or System Proxy) while disconnected.
- **Text and numbers** — press Enter and type directly in the highlighted field. Typing replaces the previous value. Move the cursor first to edit in place. Ctrl+U clears the field. Enter saves, Esc cancels.
- **Прямые домены**, **Личные мосты** and **Приложения TUN** — open a list and select **Добавить** or an existing entry. Enter one value per row. Use an absolute executable path for an application. Space cycles its route through Tor, direct and blocked. In **Зеркала ресурсов**, choose the resource first. Removing the last URL restores its built-in sources.
- **Delete** twice removes a selected list entry. Esc returns to the previous page. The shortcuts `I`, `C`, `B`, `O` and `E` select the interval, candidate count, bridges, obfuscated-only switch and mirrors.
- **Debian system VPN** protects settings with sudo. Select a protected field and press Enter to unlock the page. The proxy profile has separate per-user settings.
- **When changes take effect** — the two probe controls update the current session. Mirrors apply on the next resource download. For startup and routing policy changes, reconnect from the Network tab or press `R` in Debian settings.

The application persists the settings automatically. The following desktop configuration is an optional reference for administrators.


```json
{
  "anti_dpi": true,
  "whitelist": false,
  "custom_only": false,
  "obfuscated_only": false,
  "adaptive_bridges": true,
  "strict_udp": false,
  "strict_privacy": false,
  "allow_direct_resource_bootstrap": false,
  "allow_lan": true,
  "direct_domains": ["example.org", "пример.рф"],
  "exit_country": "",
  "fixed_exit": false,
  "exit_probe_count": 5,
  "exit_probe_interval_minutes": 15,
  "applications": {
    "/usr/bin/example": "block"
  },
  "mirrors": {
    "bridges.txt": ["https://mirror.example.net/tor/bridges.txt"]
  }
}
```

Leave `mirrors` empty to use the built-in sources. For custom `bridges.txt` and `whitelist-vless.txt`, **every listed URL is contacted** and valid results are combined in order, with duplicate lines removed. This changes desktop behavior for lists previously treated as fallback mirrors. Remove any backup URL you do not want queried routinely. For binary files, the first valid mirror wins. An invalid download leaves the existing file in place. Active sing-box instances watch validated local routing files and read atomic replacements without a TUN restart. Bridge and VLESS updates can be used while connected. Desktop routing policies apply on reconnect. Android applies ordinary routing edits while connected and applies a change to the privacy profile on reconnect. Switching “Только свои” or editing bridges in that mode requests an Android VPN reconnect. Check the connection status if Android blocks the restart. Desktop strict and ordinary connections use separate VLESS candidate files.

Existing settings and update history are read before writes and policy updates. A damaged file is left untouched. Generated Linux and Windows computer-sharing installers verify a pinned SHA-256 for the sing-box archive before unpacking or installing it.

### Strict privacy

- **Android 10+.** Enable **Settings → Защита и маршрутизация → Строгая приватность** and reconnect. Android must have **Always-on VPN** and **Block connections without VPN** enabled for Plastun. Captive-portal bypass, LAN sharing, and the per-app **DIRECT** exclusions are suspended in this profile.
- **Debian, AppImage and Windows.** Set `"strict_privacy": true` and reconnect in **TUN** mode. System Proxy is refused in this profile. Desktop protection applies while the TUN engine is running. Blocking traffic after the desktop process exits or crashes requires a separate system firewall policy.
- Captured traffic uses Tor by default. A and AAAA queries receive local FakeIP answers and their names are resolved when connections are opened through Tor. Other DNS query types use HTTPS through Tor. Captured non-DNS UDP and ordinary local-network access are blocked. The explicit `direct_domains` list remains a TCP exception and resolves through the direct resolver. Bootstrap infrastructure can also require direct DNS to reach the first transport.
- Bridge selection excludes vanilla bridges in strict mode. Whitelist candidates in this profile must use TLS or REALITY. Android reports a transport startup failure instead of retrying lyrebird without the configured proxy. Resource updates use HTTPS through Tor. Enable **Прямая загрузка до запуска Tor**, or set `"allow_direct_resource_bootstrap": true`, to explicitly allow direct HTTPS downloads when there is no configured Tor SOCKS endpoint. A timed-out download through an existing endpoint does not automatically trigger direct HTTPS in strict mode. With that option disabled, the starter or last validated resources remain available offline.

The strict profile controls network routing. Bridge transports affect what the access network can see. Browser fingerprinting and application identity are controlled by the applications themselves.

### Direct domains

Add a domain such as `example.org` to route it and its subdomains directly. Use bare hostnames. Internationalized domains are supported. The split profile gives explicitly assigned Tor and Block apps priority. In the strict profile, explicit direct domains are TCP exceptions for the tunnel as a whole, subject to attributed Block rules.

- **Android.** Open **Settings → Защита и маршрутизация → Прямые домены**. Enter one domain per line and press **Сохранить домены**.
- **Debian, AppImage and Windows.** Open **Настройки → Прямые домены → Добавить**, enter a domain and press Enter. Reconnect to apply the new rules.

Remove all entries or use an empty array to clear your direct-domain rules.

### Tor exit mode and country

On Android open **Настройки → Страна выхода Tor** and tap the mode button. On Debian, AppImage and Windows use **Настройки → Выход Tor** and **Страна выхода**. Enter a two-letter code or clear the field for automatic country selection. Reconnect after changing the mode or country.

- **Fixed** (`"fixed_exit": true`). On first use Plastun tests candidates on this device and saves the winning relay fingerprint separately for each country preference, including the empty preference. Until a relay is selected, ordinary Tor exits are blocked. The first test retries after one minute if it finds no usable relay. Reconnects, restarts, bridge switches and health checks keep a saved fingerprint. If a saved exit is unavailable or blocks a destination, change it manually or switch modes.
- **Automatic** (default, `"fixed_exit": false`). Tor can serve traffic within the country preference while the initial test runs. Plastun then selects one relay for the session and tests alternatives at the configured interval after each completed round or manual change (15 minutes by default). If the first selection fails it retries after one minute. Subsequent rounds test the current relay in addition to the requested candidates. A challenger needs at least **5 more points out of 100** to replace a working relay. If the current relay fails its test, the best successful challenger wins. With no successful alternative the current choice stays in place. Sleep or loss of connectivity can delay the next round. Automatic mode never overwrites a saved fixed choice.
- **Country** applies in both modes. Use `"exit_country": "de"` for Germany or `""` for no country preference. RU and BY are excluded unless explicitly selected. Selecting automatic country leaves the mode unchanged.

### If the test Tor instance cannot start

For first selection or a manual change on Android, Debian, AppImage and Windows, Plastun uses the highest-ranked eligible relay from the main Tor directory when the separate test instance cannot bootstrap. This can take up to 75 seconds before fallback. The country filter, exclusions and manual exclusion of the previous fingerprint still apply. The UI identifies a directory-based selection. Its speed has not yet been measured.

- **Fixed mode** saves the selected fingerprint and a pending verification marker. After the main connection becomes ready, Plastun retries the selected relay in the background one minute after each attempt. Verification resumes after restart, stops on success and never changes a fixed exit. If the relay itself is unusable, use the manual change button.
- **Automatic mode** resumes comparisons at the configured interval. Failure to start a background probe leaves the existing session selection intact.
- A cancelled check, changed network, empty shortlist or completed round in which all candidates failed does not trigger this fallback. No direct connection is used as a substitute for Tor.

### Automatic exit check interval

Set a whole number of minutes from **1 to 1440**. Existing installations default to **15 minutes**. Shorter intervals use more data and battery.

- **Android** — open **Настройки → Страна выхода Tor**, select **Автоматический**, tap **Интервал проверки**, enter minutes and save. The running service recalculates the next check from the end of the last round. A check already in progress finishes normally.
- **Debian, AppImage and Windows** — open **Настройки** with `4`. Press `I` for the automatic interval in minutes or `C` for the number of candidates. Type a number, press `Enter` to save or `Esc` to cancel. Both controls work without opening a file or reconnecting. In Debian system VPN mode saving requires sudo. Fields marked `sudo` are protected until unlocked.

The desktop controls save the selected value for the next launch and update the running session. The new interval is measured from the end of the previous round. Shortening it can make a check due immediately. A running test finishes with its original candidates. If a Debian service does not acknowledge an update, the terminal reports that the setting was saved only.

The interval only controls automatic exit comparisons. It leaves fixed exits, the initial one-minute retry, bridge checks, IP display and resource refresh timers unchanged. Rounds never overlap.

### On-device exit tests

Choose **Проверять нод** on Android or press `4` then `C` on desktop. Valid choices are **3, 5 (default) and 10**. A country with fewer eligible relays uses the available candidates. The new count takes effect on the next selection, including manual changes in fixed mode.

1. Plastun filters running, valid exits by country using Tor’s local GeoIP database. It excludes the selected fingerprint from challengers and shortlists Stable relays first, then Fast, then higher estimated bandwidth. Ties are randomized.
2. A separate Tor process uses the active bridge batch and its own control and SOCKS sockets. Candidates are tested sequentially with separate SOCKS credentials. The main Tor stays running. Exit tests and bridge probes share resources, so tests can temporarily slow other traffic. Progress shows the candidate number, leading speed and request time.
3. Each relay must complete a small HTTPS request to Tor Check and three complete 57,609-byte downloads of the pinned GitHub test image listed in `shared/policy.json`. All requests go through the probe. A timeout, short download or request failure disqualifies that relay. Five successful candidates transfer about 864 kB of image data, or 1.04 MB with a sixth baseline, plus Tor startup, transport and HTTPS overhead. A round can take several minutes.
4. The score gives up to 40 points for median transfer speed relative to the fastest candidate, 25 for consistency (shortest divided by longest download time), 20 for the small request (shortest time divided by this relay’s time) and 15 for completing every request. The small request includes circuit setup and HTTPS. These measurements estimate short-term performance through the test circuit. Real sites, the main circuit and long transfers can behave differently.

Both modes use `ExitNodes` after selection. A relay can use multiple outgoing addresses. Reusing one relay makes activity easier to correlate across sites. Direct routes bypass Tor and onion services do not use an exit. The test endpoints can observe the requests from the tested relays.

### Android GeoIP and startup diagnostics

The APK includes both `tor-geoip` (IPv4) and `tor-geoip6` (IPv6). The main and probe Tor instances use these as `GeoIPFile` and `GeoIPv6File`. Both files have separate entries in Resources and can be updated independently. Rebuild the starter assets with `scripts/fetch-bundled-resources.sh` before building the APK.

The emulator test verifies both assets before installation. On bootstrap timeout, look for `exit probe:` in the test output. A probe bootstrap value of -1 means no readable progress response. The control socket, SOCKS socket and service binding flags help distinguish a startup problem from a failed download. A missing database warning alone does not identify why a probe timed out.

### Current Tor exit

On Android, Debian, AppImage and Windows the Network screen shows the latest IP and country observed through Tor. The first check starts when Tor is ready. While connected, Plastun repeats the check about every five minutes and refreshes after changes of network or bridge, resume and manual exit rotation. The timer does not wake a sleeping device. A failed check clears the IP and retries after about a minute. Missing GeoIP data leaves the IP visible with an unknown country.

The check contacts [Tor Check](https://check.torproject.org/api/ip) over Tor SOCKS only. It does not request a new circuit or change your selected country. The country comes from Tor’s local GeoIP data. The observed IP belongs to the check circuit. Before the first automatic selection, a browser can use another exit. Existing connections can keep an earlier exit in either mode. On Debian, the service shares the observation with the terminal through systemd StatusText. In system VPN mode other local accounts able to inspect that unit can see the exit IP and country.

### Check a different exit IP

On Android, tap **Сменить выходную ноду** on the Network tab when connected. On Debian, AppImage and Windows press `N` on the Network tab. Debian TUN uses non-interactive sudo or a graphical authorization prompt. The terminal remains active. The selected country and any direct routing exceptions stay unchanged.

1. In both modes the button runs a fresh round of on-device tests, excluding the currently selected fingerprint. The fastest qualifying alternative by score is tried first, even when the old exit is faster. If all measured candidates fail, the current choice stays in place. If the test instance cannot start, the directory fallback applies. Allow an ongoing test to finish before requesting a manual change. Plastun checks the previous IP over HTTPS through the main Tor SOCKS endpoint using [Tor Check](https://check.torproject.org/api/ip). If the previous IP is unavailable, the request still proceeds and the result cannot confirm an IP change. There is no direct fallback.
2. Each attempt uses a different tested relay in score order. In fixed mode the last applied fingerprint stays saved even if the IP check fails. In automatic mode the periodic schedule resumes after the request. In both modes Plastun asks Tor for new circuits with `SIGNAL NEWNYM`, waits 11 seconds and checks again. There are up to five attempts. Slow responses may take the total time beyond one minute. A control error stops the operation.
3. **IP изменён** means the check saw a different IP. Plastun tries to avoid the last ten recorded addresses kept in memory. On the final attempt it accepts a previously seen address only if it differs from the initial one. An unchanged IP and a failed check have separate messages. Failed verification cannot undo a signal already sent.
4. The result includes the previous and observed addresses and the country of the observed IP from Tor’s local GeoIP database (`GETINFO ip-to-country`). A missing entry is shown as unknown. No separate geolocation service receives the address. Only the manual button starts this verified rotation sequence.

The result describes the test connection at that moment. Tor can use different circuits for different destinations or SOCKS identities. Existing TCP sessions may retain their old IP. Reopen a connection to test a particular site. Tor can reuse an exit, especially with a small set of exits in one country. The button cannot guarantee a new IP for every application.

### Adaptive bridges

Android, Debian, AppImage and Windows can test one downloaded bridge in an isolated Tor process while the main connection remains active. A separate health check monitors the live route about once a minute. A failed check preempts the candidate and schedules a quicker retry. Three consecutive failures can move to a fallback. Health recovery stays on when adaptive speed testing is disabled.

The default candidate interval is five minutes. A candidate is compared to the main route using three alternating pairs of downloads. The median ratio must show a gain of at least 25%. Speed-based attempts have a 15-minute cooldown. The new bridge is provisional until a health request using fresh SOCKS isolation passes through the main Tor instance. If that check fails, Plastun restores the previous bridge set. Changing bridges can affect existing circuits. User-entered bridges keep their priority and are excluded from speed probes.

### Recovery after sleep or a stalled connection

On Android, Debian, AppImage and Windows, a gap of more than 30 seconds in the monitoring loop triggers a new check when the loop runs again and Tor and the network are available. A network change also triggers a check. These checks and failure retries use fresh SOCKS isolation. The app does not wake a sleeping device. The probes test HTTPS through Tor SOCKS and cannot diagnose every application DNS or TUN failure.

After three consecutive failures Plastun requests new Tor circuits even with one bridge set, rotates to another set if available, and requests a resource check. A successful health request clears the outage history. Switching bridge sets alone does not. If failures persist for at least three minutes and three rounds, the next failed round (including the third if already eligible) triggers stronger recovery.

- Android requests a VPN service restart. Use Android VPN lockdown to prevent direct traffic during restarts.
- Debian relies on systemd restart on failure. Windows and AppImage use the built-in reconnect scheduler. A restart may interrupt open connections and temporarily remove desktop routing.
- In strict desktop mode Plastun first resets Tor networking through its control socket while keeping TUN up. A control failure can still cause a service restart. Strict mode does not authorize direct downloads when Tor stalls.

### Resource updates

While running, Plastun normally checks for due updates about every 15 minutes. Bridge and VLESS feeds are normally due every hour, routing sets every day, and Tor GeoIP every week. Recovery can bring forward bridge and VLESS downloads, with a 10-minute minimum interval since the previous check. Each built-in list uses its first valid mirror. Current data is preserved on failed downloads; Android also decodes binary rule sets before replacing them.

### VLESS whitelist transport

When whitelist mode is enabled, the initial sing-box group starts with up to 20 candidates drawn from the configured subscriptions. When public WebTunnel targets are available and **only my bridges** is off, the live pool checks new VLESS candidates through the HTTPS origins of up to two public WebTunnel hosts. New streams can use a verified route without restarting TUN. Existing streams retain their prior transport. If a live Tor health check fails during the two-minute trial, the pool restores its previous route. This check measures HTTPS reachability to the WebTunnel host; a complete Tor bootstrap is measured separately by the bridge probe. The bootstrap group remains available if there is no qualified live route.

The Tor checks run through Tor against the Tor Project and Example Domain. The speed sample is a fixed 57,609-byte file. These checks use their own test requests.

See the [review and manual verification checklist](docs/AUDIT-RU.md) for remaining limitations.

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

### Фоновый выбор маршрута Tor на Android, Windows и Linux

На всех платформах параметр `adaptive_bridges` включает также проверку маршрута.
Через 30 секунд после подключения, затем примерно каждые 2 минуты Plastun
скачивает через Tor контрольный файл с raw.githubusercontent.com (57 609 байт,
около 41 МБ в сутки без повторов и накладных расходов). Измеряется полное время
запроса. Это ориентир для HTTPS, скорость конкретного сайта может отличаться.

При ошибке, времени от 3 секунд или росте времени минимум на 60% и 0,5 секунды
Plastun повторяет проверку через 30 секунд. После двух плохих результатов
он прогревает две другие группы соединений в том же Tor и сравнивает медианы
трёх загрузок. Для смены нужен выигрыш от 25% и 0,2 секунды. Повторный поиск
возможен через 5 минут, после переключения действует пауза 15 минут.
При смене сети история замеров сбрасывается.

Новые подключения sing-box используют выбранную группу Tor. Открытые потоки
продолжают работать через прежний маршрут. Tor сам выбирает цепочки внутри
группы, поэтому смена IP или страны не гарантирована. Настройки страны действуют
для всех групп. Клавиша N отдельно запрашивает NEWNYM в фоне. В Debian VPN
используется sudo без ввода в терминале, при необходимости — графический
агент polkit. Без агента и действующей авторизации sudo запрос может завершиться
ошибкой. Прокси и AppImage дополнительных прав для N не запрашивают.

На Windows и Android группы различаются учётными данными SOCKS5, на Linux —
локальными сокетами. Для Windows нужно пересобрать sing-box, для Android —
libbox. Сборки с прежними нативными библиотеками несовместимы с новой
конфигурацией. На Android настройка называется «Адаптивные мосты и маршруты».
При выборе маршрута приложение не меняет правила прямого подключения.

Если замедление подтвердилось и ни одна альтернативная цепочка не выиграла,
автоматический режим (`"fixed_exit": false`) запускает досрочное сравнение
выходных узлов. В фиксированном режиме сохраняется выбранный выходной узел,
меняется только путь до него. На экране сети страна обозначается кодом из двух
букв, при отсутствии данных — прочерком.
