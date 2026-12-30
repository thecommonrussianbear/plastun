"""Render a single sanitized Actions report from job results and explicit outputs."""
import json
import os

TITLES={
    "core-linux":"Ядро Linux", "core-windows":"Ядро Windows",
    "soak-linux":"Нагрузка Linux", "soak-windows":"Нагрузка Windows",
    "android35":"Android 15 · API 35",
    "version":"Исходники и совместимость", "apk":"Android ARM", "deb":"Linux DEB и AppImage",
    "windows":"Windows x64", "linux-packages":"RPM и Flatpak", "systemd":"Linux · служба systemd",
    "e2e-apks":"Android x86_64", "e2e":"Эмулятор Android", "bundle":"Общий архив сборок"
}
LABELS={
    "resources":"Доступность источников", "signatures":"Состав APK и подписи", "signed":"Ключ релизной подписи",
    "feeds":"Доступность и содержимое публичных списков",
    "endurance":"Длительная работа ядра, память и открытые дескрипторы",
    "android_handoff":"Переход Wi-Fi → мобильная сеть → Wi-Fi с VPN",
    "combinations":"Все режимы и стратегии в TUN и прокси",
    "native":"Go vet, тесты и гонки", "desktop":"Окно, поиск страны, выбор и смена маршрута",
    "tor_preview":"Страны Tor до подключения", "mixed_live":"Внешний HTTPS через MIXED",
    "quic":"20 локальных пар клиент–сервер", "transports":"Конфигурации транспортов",
    "tray":"Меню и автозапуск", "duplicate":"Запуск EXE и отказ второго экземпляра",
    "recovery":"Восстановление прокси", "scale":"Импорт 10 000 адресов", "flatpak":"Запуск Flatpak",
    "android_ui":"Поиск страны и сохранение настроек", "android_idle":"Сон, пробуждение и планировщик",
    "android_preview":"Предварительная проверка Tor", "android_vpn":"VPN, маршрутизация и восстановление"
}
STATE={"success":"Пройдено","failure":"Ошибка","skipped":"Пропущено","cancelled":"Отменено",
       "true":"Есть","false":"Нет","":"Нет результата"}
ADVISORY={"feeds","android_handoff","resources","tor_preview","mixed_live","flatpak","android_preview"}


EXPECTED = {
    "core-linux": ("native",),
    "soak-linux": ("endurance",), "soak-windows": ("endurance",),
    "apk": ("signatures", "resources"),
    "deb": ("combinations", "feeds", "scale", "desktop", "quic", "transports", "tor_preview", "resources", "mixed_live"),
    "windows": ("combinations", "feeds", "scale", "desktop", "quic", "transports", "tray", "duplicate", "recovery", "tor_preview", "mixed_live"),
    "linux-packages": ("flatpak",),
    "e2e": ("android_ui", "android_idle", "android_preview", "android_handoff", "android_vpn"),
    "android35": ("android_ui", "android_idle"),
}


def report(jobs, strict, public):
    summary=["## Plastun · проверки","", "| Платформа | Проверка | Статус |","|---|---|---|"]
    failed=[]
    def add(job,key,status,optional=False):
        label=LABELS.get(key,"Всё задание")
        state=STATE.get(status,"Нет результата")
        if optional and status=="failure" and not strict:
            state="Предупреждение"
        summary.append(f"| {TITLES[job]} | {label} | {state} |")
    for job in TITLES:
        detail=jobs.get(job,{})
        result=detail.get("result","")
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
    summary+=["","Внешние пробы Tor и MIXED "+("включены." if public else "выключены."),
              "Строгая проверка дополнительных результатов "+("включена." if strict else "выключена."),
              "Тесты на эмуляторе и виртуальных машинах не подтверждают работу на каждом физическом устройстве или в каждой сети."]
    if failed:summary+=["","Обязательные проверки без успешного результата — "+", ".join(failed)]
    return "\n".join(summary)+"\n",failed


if __name__=="__main__":
    md,failed=report(json.loads(os.environ["RESULTS"]),os.getenv("STRICT")=="true",os.getenv("PUBLIC")=="true")
    with open(os.environ["GITHUB_STEP_SUMMARY"],"a",encoding="utf-8") as stream:stream.write(md)
    if failed:raise SystemExit(1)
