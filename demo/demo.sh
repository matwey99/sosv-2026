#!/usr/bin/env bash
set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$SCRIPT_DIR")"
BIN="$ROOT/build/ids"
GUI="$ROOT/build/ids_gui"

if [ ! -x "$BIN" ] || [ ! -x "$GUI" ] || [ ! -x "$ROOT/tests/make_pcap" ]; then
    echo "Сначала соберите проект: cmake -S . -B build && cmake --build build -j && make"
    exit 1
fi

DEMO_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sosv-demo.XXXXXX")"
"$ROOT/tests/make_pcap" "$DEMO_DIR/pcaps"
cp "$ROOT/demo/rules.ini" "$DEMO_DIR/rules.ini"
PCAP="$DEMO_DIR/pcaps/demo_attack.pcap"

printf 'admin\nadmin\nadmin\nadmin\nadmin\n12\n%s\n\n0\n' "$PCAP" | (cd "$DEMO_DIR" && "$BIN") > "$DEMO_DIR/import.log" 2>&1
if ! grep -q "Событий: 9" "$DEMO_DIR/import.log"; then
    echo "Не удалось подготовить демо-журнал:"
    tail -20 "$DEMO_DIR/import.log"
    exit 1
fi

echo "Демо-каталог: $DEMO_DIR"
echo "События demo_attack.pcap загружены в журнал (9 событий, alerts.pcap создан)."
echo
echo "Сценарий защиты:"
echo "  1. Войти в графическую версию: логин admin, пароль admin."
echo "  2. Открыть «Сенсор → Правила сенсора…» и показать настраиваемые пороги и домены C2."
echo "  3. Показать журнал: сканирование, подбор пароля, SYN-флуд, C2-порт, C2-домены, DNS-туннель, ICMP-флуд."
echo "  4. Выбрать событие и выполнить «Реагирование» (например, 10.0.0.5)."
echo "  5. «Сенсор → Открыть alerts.pcap в Wireshark» — показать кадр-триггер."
echo "  6. «Сервис → Экспорт правил блокировки…» — сохранить nftables/pf/iptables."
echo "  7. «Журнал → Экспорт CSV…» и «Сервис → Сводка по журналу»."
echo
(cd "$DEMO_DIR" && "$GUI")
