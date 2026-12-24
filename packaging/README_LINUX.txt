СОСВ-2026 — версия 1.0 (Linux x86_64)

Запуск AppImage:
  chmod +x SOSV-2026-linux-x86_64.AppImage
  ./SOSV-2026-linux-x86_64.AppImage

Если в системе нет FUSE (например, свежая Ubuntu без libfuse2), используйте:
  ./SOSV-2026-linux-x86_64.AppImage --appimage-extract-and-run
или распакуйте архив и запустите:
  tar -xzf SOSV-2026-linux-x86_64.tar.gz
  ./SOSV-2026/AppRun

При первом запуске создайте логин и пароль (по ТЗ — 3 попытки входа).
Рабочий каталог: ~/Documents/SOSV-2026/
Там создаются events.bin, critical.bin, auth.txt, alerts.pcap и rules.ini.

Быстрое демо (в архиве tar.gz):
  ./SOSV-2026/Показать_демо_консоль.sh
      создаёт временный журнал, импортирует demo_attack.pcap и печатает
      результат: 205 пакетов → 9 событий, список событий и alerts.pcap.

  ./SOSV-2026/Запустить_демо_GUI.sh
      копирует rules.ini и demo_attack.pcap в ~/Documents/SOSV-2026
      и открывает графическую версию. В окне выберите:
      «Журнал → Импорт PCAP…» → ~/Documents/SOSV-2026/demo_attack.pcap

Демо вручную (AppImage или tar.gz):
1. Возьмите demo_attack.pcap и rules.ini из архива tar.gz (каталог demo/)
   или из архива SOSV-2026-demo.zip.
2. Скопируйте оба файла в ~/Documents/SOSV-2026/.
3. Запустите приложение: «Журнал → Импорт PCAP…» → demo_attack.pcap.
4. Должно появиться 9 событий (полный список — demo/ОЖИДАЕМЫЙ_РЕЗУЛЬТАТ.txt).
5. Проверьте остальные функции:
   «Сенсор → Открыть alerts.pcap в Wireshark»,
   «Сервис → Экспорт правил блокировки…»,
   «Журнал → Экспорт CSV…»,
   «Сервис → Сводка по журналу».

В архиве tar.gz внутри каталога SOSV-2026/:
  AppRun, README_RUN.txt, demo/ (demo_attack.pcap, rules.ini,
  ОЖИДАЕМЫЙ_РЕЗУЛЬТАТ.txt), Показать_демо_консоль.sh,
  Запустить_демо_GUI.sh, usr/bin/{ids,ids_gui,make_pcap}.
В AppImage те же файлы находятся внутри образа.

Требуется Linux x86_64 с glibc 2.35+ (Ubuntu 22.04+, Debian 12+,
Fedora 36+ и новее).
