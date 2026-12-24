СОСВ-2026 — версия 1.0 (Linux x86_64)

Запуск AppImage:
  chmod +x SOSV-2026-linux-x86_64.AppImage
  ./SOSV-2026-linux-x86_64.AppImage

Если в системе нет FUSE (например, свежая Ubuntu без libfuse2), используйте:
  ./SOSV-2026-linux-x86_64.AppImage --appimage-extract-and-run
или распакуйте архив SOSV-2026-linux-x86_64.tar.gz и запустите:
  ./SOSV-2026/AppRun

При первом запуске создайте логин и пароль (по ТЗ — 3 попытки входа).
Рабочий каталог: ~/Documents/SOSV-2026/
Там создаются events.bin, critical.bin, auth.txt, alerts.pcap и rules.ini.

Демо:
1. Скопируйте demo/rules.ini и demo/demo_attack.pcap из каталога приложения
   (или из архива релиза) в ~/Documents/SOSV-2026/.
2. В приложении выберите «Журнал → Импорт PCAP…» и укажите demo_attack.pcap.
3. Должно появиться 9 событий.
4. «Сенсор → Открыть alerts.pcap в Wireshark», «Сервис → Экспорт правил блокировки…»,
   «Журнал → Экспорт CSV…», «Сервис → Сводка по журналу».

Внутри AppDir есть консольная версия usr/bin/ids и генератор PCAP usr/bin/make_pcap.
Требуется Linux x86_64 с glibc 2.35+ (Ubuntu 22.04+, Debian 12+, Fedora 36+ и новее).
Для старых дистрибутивов собирайте из исходников по README репозитория.
