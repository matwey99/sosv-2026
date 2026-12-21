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

run() {
    local dir="$1" input="$2"
    (cd "$dir" && "$BIN" < "$input" > transcript.txt 2>&1)
    echo "$dir/transcript.txt"
}

mklogin() {
    local dir="$1"
    mkdir -p "$dir"
    cp "$WORK/s1/auth.txt" "$dir/auth.txt"
}

echo "== Сценарий 1: полный контрольный пример (К01-К10, К12) =="
mkdir -p "$WORK/s1"
T1="$(run "$WORK/s1" "$ROOT/demo/control_input.txt")"
assert_contains К01 "заставка с названием"            "$T1" "СИСТЕМА ОБНАРУЖЕНИЯ СЕТЕВЫХ ВТОРЖЕНИЙ"
assert_contains К01 "первичная настройка"             "$T1" "Учётные данные не найдены — выполним первичную настройку."
assert_contains К01 "учётная запись создана"          "$T1" "Учётная запись создана (пароль сохранён только в виде хеша)."
assert_contains К02 "неверный пароль отклонён"        "$T1" "Неверные учётные данные. Осталось попыток: 2."
assert_contains К02 "успешный вход"                   "$T1" "Вход выполнен. Добро пожаловать, operator!"
assert_contains К03 "файл создан, 6 записей"          "$T1" "Файл events.bin создан. Записей: 6."
assert_contains К04 "просмотр журнала"                "$T1" "Исходный файл (журнал событий):"
assert_contains К05 "добавление записи 7"             "$T1" "Запись добавлена. Номер записи: 7."
assert_contains К05 "изменение записи"                "$T1" "Запись изменена:"
assert_contains К05 "отмена не меняет файл"           "$T1" "Операция отменена. Файл не изменён."
assert_contains К05 "удаление записи 7"               "$T1" "Запись удалена. Осталось записей: 6."
assert_contains К06 "поиск: найдено 3 записи"         "$T1" "Найдено записей: 3."
assert_contains К06 "поиск: совпадений нет"           "$T1" "Совпадений не найдено."
assert_contains К07 "второй файл: 2 события"          "$T1" "Во второй файл critical.bin записано событий: 2. Исходный файл не изменён."
assert_contains К08 "просмотр второго файла"          "$T1" "Второй файл (критические инциденты):"
assert_contains К09 "сортировка выполнена"            "$T1" "Результат сортировки (исходный файл не изменён):"
assert_contains К09 "фильтрация выполнена"            "$T1" "Результат фильтрации (исходный файл не изменён):"
assert_contains К10 "неверная команда меню"           "$T1" "Ошибка: введите целое число от 0 до 13."
assert_contains К10 "неверная дата отклонена"         "$T1" "Ошибка: неверный формат даты. Пример: 27.11.2026 10:45."
assert_contains К10 "неверный IP отклонён"            "$T1" "Ошибка: неверный IPv4-адрес (пример: 192.168.1.7)."
assert_contains К12 "блокировка по числу событий"     "$T1" "Сводка по источнику 10.0.0.5: событий — 3, максимальная критичность — 3."
assert_contains К12 "статус присвоен 3 событиям"      "$T1" "Статус «заблокировано» присвоен событиям: 3."
assert_contains К12 "блокировка по критичности 5"     "$T1" "Сводка по источнику 192.168.1.7: событий — 1, максимальная критичность — 5."
assert_contains К12 "порог не превышен"               "$T1" "Порог реагирования не превышен (нужно 3 событий или критичность 5). Статусы не изменялись."
assert_contains К11 "штатное завершение"              "$T1" "Файлы закрыты. Работа завершена."

if awk '/Результат сортировки/{f=1} f && /^   4 \|/{print; exit}' "$T1" | grep -q "DDoS"; then
    printf '  PASS  К09  порядок сортировки: первая запись — DDoS (критичность 5)\n'
else
    printf '  FAIL  К09  порядок сортировки: первая запись — DDoS (критичность 5)\n'
    echo "К09|порядок сортировки" >> "$FAILLOG"
fi
TOTAL=$((TOTAL + 1))

echo "== Сценарий 2: повторный запуск и сохранность данных (К11) =="
mkdir -p "$WORK/s2"
cp "$WORK/s1/auth.txt" "$WORK/s1/events.bin" "$WORK/s2/"
printf 'operator\nIds2026!\n2\n\n0\n' > "$WORK/s2/input.txt"
T2="$(run "$WORK/s2" "$WORK/s2/input.txt")"
assert_contains К11 "повторный вход"                  "$T2" "Вход выполнен. Добро пожаловать, operator!"
assert_contains К11 "записи сохранены (6)"            "$T2" "Всего записей: 6"
assert_contains К11 "статусы блокировки сохранены"    "$T2" "заблокировано"

echo "== Сценарий 3: отсутствие файла (К10) =="
mklogin "$WORK/s3"
printf 'operator\nIds2026!\n2\n\n0\n' > "$WORK/s3/input.txt"
T3="$(run "$WORK/s3" "$WORK/s3/input.txt")"
assert_contains К10 "файл не найден"                  "$T3" "Ошибка: файл events.bin не найден. Сначала создайте его (пункт меню 1)."
assert_contains К10 "работа продолжается"             "$T3" "Файлы закрыты. Работа завершена."

echo "== Сценарий 4: нарушение формата файла (К10) =="
mklogin "$WORK/s4"
cp "$WORK/s1/events.bin" "$WORK/s4/events.bin"
printf 'X' >> "$WORK/s4/events.bin"
printf 'operator\nIds2026!\n2\n\n0\n' > "$WORK/s4/input.txt"
T4="$(run "$WORK/s4" "$WORK/s4/input.txt")"
assert_contains К10 "формат нарушен"                  "$T4" "Ошибка: файл events.bin не соответствует формату записей."

echo "== Сценарий 5: пустой файл (К04) =="
mklogin "$WORK/s5"
: > "$WORK/s5/events.bin"
printf 'operator\nIds2026!\n2\n\n0\n' > "$WORK/s5/input.txt"
T5="$(run "$WORK/s5" "$WORK/s5/input.txt")"
assert_contains К04 "пустой файл"                     "$T5" "Файл events.bin пуст: записей нет."

echo "== Сценарий 6: три неверные попытки входа (К02) =="
mklogin "$WORK/s6"
printf 'operator\nbad1\noperator\nbad2\noperator\nbad3\n' > "$WORK/s6/input.txt"
T6="$(run "$WORK/s6" "$WORK/s6/input.txt")"
assert_contains К02 "доступ закрыт после 3 попыток"   "$T6" "Доступ к записям закрыт."

echo
echo "== Итог по контрольным проверкам =="
FAILED=0
for code in К01 К02 К03 К04 К05 К06 К07 К08 К09 К10 К11 К12; do
    if grep -q "^$code|" "$FAILLOG"; then
        printf '  %s  FAIL\n' "$code"
        FAILED=1
    else
        printf '  %s  PASS\n' "$code"
    fi
done
echo "Всего утверждений: $TOTAL"
if [ "$FAILED" -ne 0 ]; then
    echo "РЕЗУЛЬТАТ: FAIL"
    exit 1
fi
echo "РЕЗУЛЬТАТ: PASS — все контрольные проверки К01-К12 выполнены"
