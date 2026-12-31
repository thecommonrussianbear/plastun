"""Render a single sanitized Actions report from job results and explicit outputs."""
import json
import os

TITLES={
    "core-linux":"Ядро Linux", "core-windows":"Ядро Windows",
    "soak-linux":"Нагрузка Linux", "soak-windows":"Нагрузка Windows",
    "android35":"Android 15 · API 35", "android37":"Android 17 · API 37",
    "version":"Исходники и совместимость", "apk":"Android ARM", "deb":"Linux DEB и AppImage",
    "windows":"Windows x64", "linux-packages":"RPM и Flatpak", "systemd":"Linux · служба systemd",
    "e2e-apks":"Android x86_64", "e2e":"Android 14 · API 34", "bundle":"Общий архив сборок"
}
SWITCHES=("vpn_failover","vpn_reconnect","vpn_sweep","vpn_countries","vpn_geo_outage",
          "vpn_probe_partial","vpn_probe_total","vpn_probe_recovery","vpn_probe_active",
          "vpn_dead_prefix","vpn_real_traffic","vpn_gain","tor_bridge","tor_exit")
LABELS={
    "vpn_failover":"VPN · обрыв и переход на самый быстрый резерв в выбранной стране",
    "vpn_reconnect":"VPN · восстановление передачи данных с готовым резервом и без него",
    "vpn_sweep":"VPN · непрерывный обход при смене сервера, перепроверка и очистка журналов",
    "vpn_countries":"VPN · страны по мере проверки",
    "vpn_geo_outage":"VPN · отказ геосервисов, локальный GeoIP и ограничение страны",
    "vpn_probe_partial":"VPN · частичная недоступность проверочных сервисов",
    "vpn_probe_total":"VPN · полный отказ сервисов, новый маршрут не подтверждён",
    "vpn_probe_recovery":"VPN · возврат восстановившихся проверочных сервисов",
    "vpn_probe_active":"VPN · сохранение рабочего маршрута при отказе сервисов, медленная загрузка, резерв, IPv4 и IPv6",
    "vpn_dead_prefix":"VPN · 100 недоступных серверов перед рабочим",
    "vpn_real_traffic":"VPN · VLESS и HTTPS, массовые EOF и восстановление",
    "vpn_gain":"VPN · сохранение при +9,9%, смена при +10% и выбор страны",
    "tor_bridge":"Tor · смена моста и сохранение резерва",
    "tor_exit":"Tor · смена выходной ноды по измерениям",
    "android_rules":"Правила Android · DNS, IPv4/IPv6 и UDP на ядре Linux",
    "native_win":"Go vet, тесты ядра и рейтинг 20 000 серверов",
    "service_restart":"systemd · запуск, блокировки и восстановление после аварии",
    "tun_restart":"TUN · обмен данными, аварийное завершение и повторный запуск",
    "routing_live":"Передача пакетов · DNS, IPv4/IPv6, блокировка UDP и восстановление",
    "android_endurance":"VPN в фоне · процесс, память и обход",
    "android_screen":"HTTPS через VPN с выключенным экраном",
    "resources":"Доступность источников", "signatures":"Состав APK и подписи", "signed":"Ключ релизной подписи",
    "feeds":"Доступность и содержимое публичных списков",
    "endurance":"Длительная работа ядра, память и открытые дескрипторы",
    "android_handoff":"Переход Wi-Fi → мобильная сеть → Wi-Fi с VPN",
    "combinations":"Все режимы и стратегии в TUN и прокси",
    "native":"Go vet, тесты, гонки и рейтинг 20 000 серверов", "desktop":"Окно, поиск страны, выбор и смена маршрута",
    "tor_preview":"Страны Tor до подключения", "mixed_live":"Внешний HTTPS через MIXED",
    "quic":"20 локальных пар клиент–сервер", "transports":"Конфигурации транспортов",
    "tray":"Меню и автозапуск", "duplicate":"Запуск EXE и отказ второго экземпляра",
    "recovery":"Восстановление прокси", "scale":"Импорт 20 000 адресов", "flatpak":"Запуск Flatpak",
    "android_ui":"Поиск страны и сохранение настроек", "android_idle":"Сон, пробуждение и планировщик",
    "android_vpn_preview":"VPN до подключения · загрузка публичных списков и запуск обхода",
    "android_preview":"Предварительная проверка Tor", "android_vpn":"VPN, маршрутизация и восстановление"
}
STATE={"success":"Пройдено","failure":"Ошибка","skipped":"Пропущено","cancelled":"Отменено",
       "true":"Есть","false":"Нет","":"Нет результата"}
ADVISORY={"android_endurance","android_screen","feeds","android_handoff","resources","tor_preview","mixed_live","flatpak","android_preview","android_vpn_preview"}


ANDROID = SWITCHES + ("android_ui", "android_idle", "android_vpn_preview", "android_preview", "android_handoff", "android_vpn", "android_screen", "android_endurance")
EXPECTED = {
    "core-linux": ("native",)+SWITCHES, "core-windows": ("native_win",)+SWITCHES,
    "systemd": ("service_restart","tun_restart"), "bundle": ("android_rules",),
    "soak-linux": ("endurance",), "soak-windows": ("endurance",),
    "apk": ("signatures", "resources"),
    "deb": ("routing_live", "combinations", "feeds", "scale", "desktop", "quic", "transports", "tor_preview", "resources", "mixed_live"),
    "windows": ("routing_live","tun_restart","combinations", "scale", "desktop", "quic", "transports", "tray", "duplicate", "recovery", "tor_preview", "mixed_live"),
    "linux-packages": ("flatpak",),
    "e2e": ANDROID, "android35": ANDROID, "android37": ANDROID,
}


COLD = {"systemd": "Linux · TUN", "windows": "Windows · TUN",
        "e2e": "Android 14 · VPN", "android35": "Android 15 · VPN", "android37": "Android 17 · VPN"}


def report(jobs, strict, public, publish=False):
    if publish:
        strict = public = True
    startup_failures = {}
    reasons = {"timeout": "Истекло время загрузки эмулятора",
               "exited": "Эмулятор завершился до загрузки",
               "sdk": "Не удалось запустить инструменты Android SDK"}
    for job in ("e2e", "android35", "android37"):
        detail = jobs.get(job, {})
        outputs = detail.get("outputs") or {}
        boot = outputs.get("boot")
        if boot in reasons:
            startup_failures[job] = reasons[boot]
        elif detail.get("result") == "failure" and not boot and not any(
                outputs.get(k) in ("failure", "success") for k in ANDROID + ("cold_start", "mixed_start")):
            startup_failures[job] = "Сбой до получения результатов тестов Android"
    summary=["## Plastun · проверки","", "| Платформа | Проверка | Статус |","|---|---|---|"]
    failed=[]
    if publish and (jobs.get("apk",{}).get("outputs") or {}).get("signed")!="true":
        failed.append("apk/signed")
    def add(job,key,status,optional=False):
        label=LABELS.get(key,"Всё задание")
        state=STATE.get(status,"Нет результата")
        if optional and status=="failure" and not strict:
            state="Предупреждение"
        summary.append(f"| {TITLES[job]} | {label} | {state} |")
    for job in TITLES:
        detail=jobs.get(job,{})
        result=detail.get("result","")
        if job in startup_failures:
            summary.append(f"| {TITLES[job]} | {startup_failures[job]} | Не проверено |")
            failed.append(job)
            continue
        add(job,"job",result)
        if result!="success":failed.append(job)
        outputs = dict.fromkeys(EXPECTED.get(job, ()), "")
        outputs.update(detail.get("outputs") or {})
        for key,status in outputs.items():
            if key not in LABELS:continue
            advisory=key in ADVISORY
            add(job,key,status,advisory)
            required=(key in {"resources","flatpak"} or public) if advisory else key!="signed"
            if key=="android_vpn" and not public:required=False
            if required and status!="success" and (not advisory or strict):
                failed.append(job+"/"+key)
    summary += ["", "Переключения проверяются на заданных измерениях и отказах. Ответы Tor имитируются. Android выполняет сценарии на эмуляторах.", "", "## Первый запуск VPN с пустым кэшем", "",
                "| Платформа | VPN · первый HTTPS | HTTPS через Tor | Без Tor · первый HTTPS |",
                "|---|---:|---|---:|"]
    for job, title in COLD.items():
        if job in startup_failures:continue
        outputs = jobs.get(job, {}).get("outputs") or {}
        def timing(key):
            if not public:
                return "Пропущено"
            ms = str(outputs.get(key+"_ms", ""))
            valid = ms.isascii() and ms.isdigit() and len(ms) <= 6 and 0 < int(ms) <= 150000
            ok = outputs.get(key+"_start") == "success"
            if strict and not (valid and ok):
                failed.append(job+"/"+key+"_start")
            if valid and (ok or key == "mixed"):
                return f"{int(ms)/1000:.3f} с"
            return "Нет замера"
        normal = timing("mixed")
        tor = "Пропущено" if not public else (
            "Подтверждён" if outputs.get("mixed_start") == "success" else "Не подтверждён")
        offline = timing("cold")
        summary.append(f"| {title} | {normal} | {tor} | {offline} |")
    summary += ["", "Первый HTTPS через VPN — до 150 с. Tor стартует без прогрева, проверяется в отдельном сеансе до 480 с с момента подключения. Установка не входит в замер."]
    summary+=["","Внешние пробы Tor и VPN "+("включены." if public else "выключены."),
              "Строгая проверка дополнительных результатов "+("включена." if strict else "выключена."),
              "Тесты на эмуляторе и виртуальных машинах не подтверждают работу на каждом физическом устройстве или в каждой сети."]
    if failed:summary+=["","Обязательные проверки без успешного результата — "+", ".join(failed)]
    return "\n".join(summary)+"\n",failed


if __name__=="__main__":
    md,failed=report(json.loads(os.environ["RESULTS"]),os.getenv("STRICT")=="true",os.getenv("PUBLIC")=="true",os.getenv("PUBLISH")=="true")
    with open(os.environ["GITHUB_STEP_SUMMARY"],"a",encoding="utf-8") as stream:stream.write(md)
    if failed:raise SystemExit(1)
