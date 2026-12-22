#!/usr/bin/env bash

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$SCRIPT_DIR")"
BIN="${1:-$ROOT/ids}"
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"

if [ ! -x "$BIN" ]; then
    echo "Исполняемый файл не найден: $BIN (сначала выполните make)"
    exit 2
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILLOG="$WORK/failures"
: > "$FAILLOG"
TOTAL=0

assert_contains() {
    local code="$1" desc="$2" file="$3" text="$4"
    TOTAL=$((TOTAL + 1))
    if grep -qF -- "$text" "$file"; then
        printf '  PASS  %s  %s\n' "$code" "$desc"
    else
        printf '  FAIL  %s  %s\n' "$code" "$desc"
        printf '%s|%s\n' "$code" "$desc" >> "$FAILLOG"
    fi
}

assert_exists() {
    local code="$1" desc="$2" path="$3"
    TOTAL=$((TOTAL + 1))
    if [ -f "$path" ]; then
        printf '  PASS  %s  %s\n' "$code" "$desc"
    else
        printf '  FAIL  %s  %s\n' "$code" "$desc"
        printf '%s|%s\n' "$code" "$desc" >> "$FAILLOG"
    fi
}

PCAPS="$WORK/pcaps"
python3 "$ROOT/tests/make_pcap.py" "$PCAPS"

mkdir -p "$WORK/auth"
printf 'operator\nIds2026!\nIds2026!\noperator\nIds2026!\n0\n' > "$WORK/auth/input.txt"
(cd "$WORK/auth" && "$BIN" < input.txt > transcript.txt 2>&1)
AUTH="$WORK/auth/auth.txt"
if [ ! -f "$AUTH" ]; then
    echo "Не удалось подготовить учётные данные (нет $AUTH)"
    cat "$WORK/auth/transcript.txt"
    exit 2
fi

prep() {
    mkdir -p "$WORK/$1"
    cp "$AUTH" "$WORK/$1/auth.txt"
}

run_in() {
    local dir="$1"
    (cd "$dir" && "$BIN" < input.txt > transcript.txt 2>&1)
    echo "$dir/transcript.txt"
}

echo "== Сценарий A: импорт scan.pcap, просмотр, поиск, реагирование =="
prep scan
cat > "$WORK/scan/input.txt" <<EOF
operator
Ids2026!
12
$PCAPS/scan.pcap

2

6
10.0.0.5

11
10.0.0.5

0
EOF
T="$(run_in "$WORK/scan")"
assert_contains К13 "скан: итог обработки PCAP" "$T" "PCAP обработан. Пакетов: 20. Событий: 1. Добавлено в журнал: 1."
assert_contains К13 "скан: событие 10.0.0.5 критичности 3" "$T" "сканирование портов: 10.0.0.5, критичность 3"
assert_contains К13 "скан: запись сохранена в журнале" "$T" "Найдено записей: 1."
assert_contains К13 "скан: порог реагирования не превышен" "$T" "Порог реагирования не превышен"
assert_exists К13 "скан: events.bin создан автоматически" "$WORK/scan/events.bin"

echo "== Сценарий B: подбор пароля (brute.pcap) =="
prep brute
cat > "$WORK/brute/input.txt" <<EOF
operator
Ids2026!
12
$PCAPS/brute.pcap

0
EOF
T="$(run_in "$WORK/brute")"
assert_contains К13 "brute: одно событие" "$T" "Событий: 1."
assert_contains К13 "brute: тип «подбор пароля», критичность 4" "$T" "подбор пароля: 192.168.1.50, критичность 4"
assert_contains К13 "brute: описание с числом попыток" "$T" "Подбор пароля: 5 попыток, порт 22"

echo "== Сценарий C: SYN-флуд (ddos.pcap) и блокировка =="
prep ddos
cat > "$WORK/ddos/input.txt" <<EOF
operator
Ids2026!
12
$PCAPS/ddos.pcap

11
198.51.100.7

0
EOF
T="$(run_in "$WORK/ddos")"
assert_contains К13 "ddos: одно событие" "$T" "Событий: 1."
assert_contains К13 "ddos: тип «DDoS-атака», критичность 5" "$T" "DDoS-атака: 198.51.100.7, критичность 5"
assert_contains К13 "ddos: порог превышен" "$T" "Порог реагирования превышен"
assert_contains К13 "ddos: статус присвоен одному событию" "$T" "Статус «заблокировано» присвоен событиям: 1."

echo "== Сценарий D: C2-порт (c2.pcap) =="
prep c2
cat > "$WORK/c2/input.txt" <<EOF
operator
Ids2026!
12
$PCAPS/c2.pcap

0
EOF
T="$(run_in "$WORK/c2")"
assert_contains К13 "c2: одно событие" "$T" "Событий: 1."
assert_contains К13 "c2: тип «вредоносное ПО», критичность 4" "$T" "вредоносное ПО: 10.0.0.66, критичность 4"
assert_contains К13 "c2: порт 4444 в описании" "$T" "Обращение к C2-порту 4444"

echo "== Сценарий E: ICMP-флуд (icmp.pcap) =="
prep icmp
cat > "$WORK/icmp/input.txt" <<EOF
operator
Ids2026!
12
$PCAPS/icmp.pcap

0
EOF
T="$(run_in "$WORK/icmp")"
assert_contains К13 "icmp: одно событие" "$T" "Событий: 1."
assert_contains К13 "icmp: подозрительная активность, критичность 2" "$T" "подозрительная активность: 10.0.0.77, критичность 2"
assert_contains К13 "icmp: описание ICMP-флуда" "$T" "ICMP-флуд: 50 пакетов"

echo "== Сценарий F: TCP-пакет с флагами FIN+PSH+URG (xmas.pcap) =="
prep xmas
cat > "$WORK/xmas/input.txt" <<EOF
operator
Ids2026!
12
$PCAPS/xmas.pcap

0
EOF
T="$(run_in "$WORK/xmas")"
assert_contains К13 "xmas: одно событие" "$T" "Событий: 1."
assert_contains К13 "xmas: подозрительная активность, критичность 2" "$T" "подозрительная активность: 10.0.0.88, критичность 2"
assert_contains К13 "xmas: описание флагов" "$T" "TCP-пакет с флагами FIN+PSH+URG"

echo "== Сценарий G: обычный трафик (clean.pcap) =="
prep clean
cat > "$WORK/clean/input.txt" <<EOF
operator
Ids2026!
12
$PCAPS/clean.pcap

2

0
EOF
T="$(run_in "$WORK/clean")"
assert_contains К13 "clean: событий нет" "$T" "Событий: 0."
assert_contains К13 "clean: журнал пуст" "$T" "Файл events.bin пуст: записей нет."

echo "== Сценарий H: повреждённый PCAP (corrupt.pcap) =="
prep corrupt
cat > "$WORK/corrupt/input.txt" <<EOF
operator
Ids2026!
12
$PCAPS/corrupt.pcap

0
EOF
T="$(run_in "$WORK/corrupt")"
assert_contains К13 "corrupt: ошибка PCAP" "$T" "Ошибка PCAP:"
assert_contains К13 "corrupt: работа продолжается" "$T" "Файлы закрыты. Работа завершена."

echo "== Сценарий I: несуществующий файл =="
prep missing
cat > "$WORK/missing/input.txt" <<EOF
operator
Ids2026!
12
$PCAPS/no_such_file.pcap

0
EOF
T="$(run_in "$WORK/missing")"
assert_contains К13 "нет файла: ошибка PCAP" "$T" "Ошибка PCAP:"

echo "== Сценарий J: правила rules.ini (порог сканирования 5) =="
prep rules_scan
printf 'port_scan_ports=5\n' > "$WORK/rules_scan/rules.ini"
cat > "$WORK/rules_scan/input.txt" <<EOF
operator
Ids2026!
12
$PCAPS/scan.pcap

0
EOF
T="$(run_in "$WORK/rules_scan")"
assert_contains К13 "rules: порог сканирования из rules.ini" "$T" "SYN-сканирование: 5 портов"
assert_contains К13 "rules: запись о сканировании" "$T" "сканирование портов: 10.0.0.5, критичность 3"

echo "== Сценарий K: demo_attack.pcap, DNS/SNI/Host и alerts.pcap =="
prep demo_attack
printf 'c2_domains=update.bad-c2.example\n' > "$WORK/demo_attack/rules.ini"
cat > "$WORK/demo_attack/input.txt" <<EOF
operator
Ids2026!
12
$PCAPS/demo_attack.pcap

0
EOF
T="$(run_in "$WORK/demo_attack")"
assert_contains К13 "demo: итог обработки" "$T" "PCAP обработан. Пакетов: 205. Событий: 9. Добавлено в журнал: 9."
assert_contains К13 "demo: C2-домен по DNS" "$T" "вредоносное ПО: 10.0.0.88, критичность 5 — Обращение к C2-домену: update.bad-c2.example"
assert_contains К13 "demo: C2-домен по TLS SNI" "$T" "вредоносное ПО: 10.0.0.89, критичность 5 — Обращение к C2-домену: update.bad-c2.example"
assert_contains К13 "demo: C2-домен по HTTP Host" "$T" "вредоносное ПО: 10.0.0.90, критичность 5 — Обращение к C2-домену: update.bad-c2.example"
assert_contains К13 "demo: DNS-туннель" "$T" "подозрительная активность: 10.0.0.77, критичность 3 — DNS-туннель: 20 имён"
assert_exists К13 "demo: alerts.pcap создан" "$WORK/demo_attack/alerts.pcap"

echo
echo "== Итог по проверкам сенсора трафика =="
FAILED=0
if grep -q "^К13|" "$FAILLOG"; then
    printf '  К13  FAIL\n'
    FAILED=1
else
    printf '  К13  PASS\n'
fi
echo "Всего утверждений: $TOTAL"
if [ "$FAILED" -ne 0 ]; then
    echo "РЕЗУЛЬТАТ: FAIL"
    exit 1
fi
echo "РЕЗУЛЬТАТ: PASS — дополнительная проверка К13 (сенсор трафика) выполнена"
