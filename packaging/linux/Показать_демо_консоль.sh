#!/bin/sh
set -u

HERE="$(dirname "$(readlink -f "$0")")"
BIN="$HERE/usr/bin/ids"
PCAP="$HERE/demo/demo_attack.pcap"

if [ ! -x "$BIN" ] || [ ! -f "$PCAP" ]; then
    echo "Запустите скрипт из распакованного архива SOSV-2026 (рядом с AppRun)."
    exit 1
fi

DEMO_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sosv-demo.XXXXXX")"
cp "$HERE/demo/rules.ini" "$DEMO_DIR/rules.ini"
cp "$PCAP" "$DEMO_DIR/demo_attack.pcap"

printf 'admin\nadmin\nadmin\nadmin\nadmin\n12\n%s\n\n0\n' "$DEMO_DIR/demo_attack.pcap" | \
    (cd "$DEMO_DIR" && LD_LIBRARY_PATH="$HERE/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" "$BIN") > "$DEMO_DIR/import.log" 2>&1

if ! grep -q "Событий: 9" "$DEMO_DIR/import.log"; then
    echo "Не удалось выполнить демонстрацию:"
    tail -30 "$DEMO_DIR/import.log"
    exit 1
fi

echo "СОСВ-2026 — демонстрация консольной версии"
echo "Каталог демо: $DEMO_DIR"
echo
grep -E "PCAP обработан|^  .*критичность" "$DEMO_DIR/import.log"
echo
echo "Созданные файлы:"
ls -l "$DEMO_DIR/events.bin" "$DEMO_DIR/alerts.pcap"
echo
echo "Подробный журнал импорта: $DEMO_DIR/import.log"
