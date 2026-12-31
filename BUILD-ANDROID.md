# Plastun 0.4.11-reality.60

В Android доступны Tor, Anti-DPI и VPN(+Anti-DPI). Список протоколов VPN ограничен VLESS, Hysteria2 и Shadowsocks. Остальные схемы отбрасываются до проверки узлов. Hysteria2 использует QUIC. Обработка TCP применяется к VLESS и Shadowsocks.

## Сборка Android arm64

Используйте Linux, JDK 17, Go 1.25.x, Python 3, Git, curl и Android SDK с платформой 37.2 и NDK 28.2.13676358. Задайте ANDROID_HOME и добавьте инструменты JDK и Go в PATH. При первой сборке нужен доступ к сети для получения зависимостей и стартовых ресурсов. Версии нативных компонентов перечислены в native/versions.env. Сценарий CI находится в .github/workflows/build.yml.

Запустите из корня распакованного проекта.

```bash
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/28.2.13676358"
export PLASTUN_ANDROID_TARGET=arm
export PLASTUN_VERSION_NAME=0.4.11-reality.60
python3 scripts/shared-policy.py --check
bash native/build-lyrebird.sh
bash native/build-libbox.sh
bash scripts/fetch-bundled-resources.sh
./gradlew -Pplastun.abis=arm64-v8a :app:assembleDebug :app:testDebugUnitTest
python3 scripts/check-apk.py app/build/outputs/apk/debug/app-debug.apk arm64-v8a
```

Результат сборки — app/build/outputs/apk/debug/app-debug.apk. Стандартная сборка использует встроенный модуль plastunstream. Отдельный процесс Igareck не требуется.

Архив содержит исходники проекта, сценарии сборки и патчи внешнего ядра. Внешние репозитории, SDK, кэши, ключи подписи и данные телефона в архив не включены. Для проверки целостности распакованных файлов выполните `sha256sum -c SHA256SUMS`.
