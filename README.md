# Plastun

Plastun — клиент Tor и прокси для Android 8.0 и новее, Windows x64 и Linux x86-64. На компьютере можно использовать системный прокси или режим VPN / TUN. Доступные варианты зависят от пакета.

## Установка

* **Android.** Установите APK для ARM. При первом подключении разрешите создание VPN. Для установки обновления поверх старой версии нужна та же подпись. APK x86-64 предназначен для эмулятора.
* **Windows.** Поместите EXE в отдельную папку, доступную для записи. Запустите приложение. Настройки сохраняются в соседней папке `plastun-data`. Автозапуск включается в меню трея.
* **Debian 13.** Из каталога со скачанным пакетом выполните `sudo apt install ./plastun*.deb`. Запустите `plastun` или `plastun --gui`. Системный VPN настраивается в терминале и требует прав администратора.
* **AppImage.** Разрешите исполнение файла командой `chmod +x ./*.AppImage` в каталоге с приложением, затем запустите его.
* **RPM.** В каталоге с пакетом выполните `sudo dnf install ./plastun*.rpm` и запустите `plastun`.
* **Flatpak.** Установите пакет командой `flatpak install --user --bundle ./plastun*.flatpak`. Запустите `flatpak run app.plastun.Client`. Для этого варианта настройте локальный прокси `127.0.0.1:12334` вручную.

## Подключение

1. Оставьте «Смешанный (MIXED)» и «Авто» для автоматического выбора. Чтобы ограничить выбор, укажите страну, тип подключения или оба параметра.
2. Нажмите «Подключить». В режиме VPN подтвердите системный запрос. Дождитесь появления протокола, страны, задержки и IP.
3. Для ручной смены нажмите «Сменить сервер». Фиксированный выход Tor отключает автоматическую смену выхода.

В терминале используйте 1–4 для навигации. В разделе «Сеть» нажмите Enter для подключения, C для выбора страны, P для типа подключения, N для смены сервера и ? для списка команд. На вкладке «Ресурсы» клавиша E открывает зеркала.

## Списки и приватность

«Импорт ZIP» добавляет новые адреса в общий рейтинг. Повторный импорт того же списка не требует переподключения. «Экспорт ZIP» сохраняет публичные списки, включая импортированные записи. Закрытые ссылки добавляйте через «Личные серверы». Храните папку данных в тайне.

В режиме MIXED трафик может идти через сторонние серверы. Используйте HTTPS. Для обязательного маршрута через Tor проверьте строгую приватность, исключения и правила UDP. Загрузка списков и проверка обновлений могут обращаться в сеть напрямую. Фоновая проверка выходов расходует трафик и заряд. На мобильной сети её можно ограничить, отключив проверку до подключения.

В строгом режиме используется Tor. На компьютере нужен VPN / TUN, на Android 10 и новее включите постоянный VPN и блокировку соединений без VPN. В этом режиме нет общего исключения для российских ресурсов. Проверьте список прямых доменов отдельно. Экспорт и просмотр рейтинга прокси отключены.

Для проверки выхода Plastun запрашивает IP и страну через выбранный маршрут у Cloudflare. При ошибке используется резервный сервис api.myip.com. Для проверки скорости используются Cloudflare и файл фиксированного размера на GitHub. Каждый набор из трёх замеров выполняется на одном сервере. В экономичном режиме ядро реже повторяет проверки, поэтому смена маршрута может занять больше времени.

## Ручная сборка

В GitHub откройте **Actions → Build → Run workflow** и подтвердите запуск без изменения параметров. По умолчанию выполняются все проверки Linux, Windows и эмуляторов Android 14 и 15, включая внешние пробы через публичные серверы, Tor и Android VPN. Строгий режим включён, поэтому сбой внешних проверок, источников или Flatpak приведёт к ошибке сборки. Релиз не публикуется, поле версии можно оставить пустым.

На Linux и Windows длительный тест занимает по 180 минут. Для короткого запуска можно уменьшить `soak_minutes` до 60, 15 или 1 минуты. Ядро передаёт данные по локальному соединению, тест отслеживает память и открытые дескрипторы. Отдельный тест за ускоренные 72 часа моделирует потерю и восстановление сети.

Результаты смотрите в `checks-summary`. Снимки Android и показания памяти и батареи находятся в `e2e-logs` и `e2e-logs-api35`. Если на эмуляторе нет пары Wi-Fi и мобильной сети, проверка перехода между ними пропускается. При включённых внешних пробах и `strict_checks` пропуск этой проверки блокирует успешное завершение.

Для проверки шести источников из своей сети запустите `python scripts/check-feeds.py` из корня репозитория. Скрипт загружает списки и проверяет формат записей без подключения к указанным в них серверам.

Сборка пакетов и длительные тесты идут параллельно на одних и тех же версиях ядер. Общий архив доступен сразу после задания `bundle`. Перед использованием дождитесь успешного `checks-summary`, включая оба нагрузочных теста.

Скачайте `Plastun-<версия>-all` из **Artifacts**. В Linux после распаковки выполните `sha256sum -c SHA256SUMS`. В Windows сравните результат `Get-FileHash .\*.exe -Algorithm SHA256` с записью в `SHA256SUMS`.

Для подписанного релиза добавьте в GitHub Secrets значения `PLASTUN_KEYSTORE_BASE64`, `PLASTUN_KEYSTORE_PASSWORD`, `PLASTUN_KEY_ALIAS` и `PLASTUN_KEY_PASSWORD`. Необязательный секрет `PLASTUN_RELEASE_ED25519_B64` содержит закрытый ключ Ed25519 в формате PEM, закодированный в base64, для подписи контрольных сумм. Не помещайте ключи в исходники. Без ключа Android обычная сборка выпускает отладочный APK. Для публикации выберите новую версию и включите `publish`.

## Спасибо

Спасибо разработчикам сетевых компонентов, авторам списков и всем, кто тестирует Plastun и сообщает об ошибках.

[Tor](https://www.torproject.org/) · [lyrebird](https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird) · [sing-box](https://github.com/SagerNet/sing-box) · [tor-android](https://github.com/guardianproject/tor-android) · [jtorctl](https://github.com/guardianproject/jtorctl) · [gVisor](https://gvisor.dev/) · [uTLS](https://github.com/refraction-networking/utls) · [Shadowsocks](https://shadowsocks.org/) · [Xray](https://github.com/XTLS/Xray-core)

[vpn-configs-for-russia](https://github.com/igareck/vpn-configs-for-russia) · [zieng2/wl](https://github.com/zieng2/wl) · [russia-v2ray-rules-dat](https://github.com/runetfreedom/russia-v2ray-rules-dat) · [russia-v2ray-rules-srs](https://github.com/JaJaBiX/russia-v2ray-rules-srs) · [Tor network-health GeoIP data](https://tpo.pages.torproject.net/network-health/metrics/geoip-data/) · [jsDelivr](https://www.jsdelivr.com/) · [Githack](https://raw.githack.com/) · [Codeberg](https://codeberg.org/)

[Android Open Source Project](https://source.android.com/) · [Kotlin](https://kotlinlang.org/) · [Kotlin coroutines](https://kotlinlang.org/docs/coroutines-overview.html) · [Jetpack Compose](https://developer.android.com/compose) · [Material 3](https://m3.material.io/) · [Go](https://go.dev/) · [SagerNet's gomobile fork](https://github.com/sagernet/gomobile) · [Python](https://www.python.org/) · [Debian](https://www.debian.org/) · [systemd](https://systemd.io/) · [AppImage](https://appimage.org/) · [Squashfs](https://github.com/plougher/squashfs-tools) · [patchelf](https://github.com/NixOS/patchelf) · [PyInstaller](https://pyinstaller.org/) · [Pillow](https://python-pillow.org/) · [windows-curses](https://github.com/zephyrproject-rtos/windows-curses) · [Gradle](https://gradle.org/) · [OpenJDK](https://openjdk.org/) · [JUnit](https://junit.org/) · [JSON-java](https://github.com/stleary/JSON-java) · [Bash](https://www.gnu.org/software/bash/) · [Git](https://git-scm.com/) · [curl](https://curl.se/)

Лицензии шрифтов DotGothic16 и Press Start 2P сохранены в `app/src/main/assets/licenses/`. При сборке в пакеты также добавляются лицензионные уведомления сторонних компонентов.
