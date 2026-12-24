#!/bin/sh
set -u

HERE="$(dirname "$(readlink -f "$0")")"
WORK="$HOME/Documents/SOSV-2026"

mkdir -p "$WORK"
cp "$HERE/demo/rules.ini" "$WORK/rules.ini"
cp "$HERE/demo/demo_attack.pcap" "$WORK/demo_attack.pcap"

cat <<EOF
СОСВ-2026 — демонстрация графической версии

Файлы демо скопированы в:
  $WORK/rules.ini
  $WORK/demo_attack.pcap

Сейчас откроется окно входа. Создайте логин и пароль (или войдите в существующую
учётную запись). Затем:
  1. «Журнал → Импорт PCAP…» → выберите $WORK/demo_attack.pcap
  2. Должно появиться 9 событий (список — demo/ОЖИДАЕМЫЙ_РЕЗУЛЬТАТ.txt).
  3. «Сенсор → Открыть alerts.pcap в Wireshark» — покажет кадры-триггеры.
  4. «Сервис → Экспорт правил блокировки…», «Журнал → Экспорт CSV…»,
     «Сервис → Сводка по журналу».

EOF
exec "$HERE/AppRun"
