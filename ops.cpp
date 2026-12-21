#include "ops.h"

#include "core.h"
#include "fileio.h"
#include "record.h"
#include "sensor.h"
#include "util.h"

#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

static void printList(const std::vector<SecurityEvent>& v) {
    printEventHeader();
    for (const auto& ev : v) printEventRow(ev);
    std::cout << "Всего записей: " << v.size() << "\n";
}

static bool checkEventsFile(const char* path, bool emptyAllowed) {
    long n = countEvents(path);
    if (n == -1) {
        std::cout << "Ошибка: файл " << path << " не найден. Сначала создайте его (пункт меню 1).\n";
        return false;
    }
    if (n == -2) {
        std::cout << "Ошибка: файл " << path << " не соответствует формату записей.\n";
        return false;
    }
    if (n == 0 && !emptyAllowed) {
        std::cout << "Файл " << path << " пуст: записей нет.\n";
        return false;
    }
    return true;
}

void opCreateFile() {
    long existing = countEvents(EVENTS_FILE);
    if (existing == -2) {
        std::cout << "Ошибка: файл " << EVENTS_FILE << " не соответствует формату записей.\n";
        return;
    }
    if (existing > 0 &&
        !askYesNo("Файл уже существует (" + std::to_string(existing) + " записей). Перезаписать? (д/н): ")) {
        std::cout << "Операция отменена. Файл не изменён.\n";
        return;
    }

    core::createEmpty(EVENTS_FILE);
    const std::string openErr = std::string("не удалось открыть для записи файл ") + EVENTS_FILE;
    const std::string writeErr = std::string("ошибка записи в файл ") + EVENTS_FILE;

    long count = 0;
    int id = 1;
    while (true) {
        SecurityEvent ev;
        inputEvent(ev, id);
        core::appendEvent(EVENTS_FILE, ev, openErr.c_str(), writeErr.c_str());
        ++count;
        ++id;
        if (!askYesNo("Ввести ещё событие? (д/н): ")) break;
    }
    std::cout << "\nФайл " << EVENTS_FILE << " создан. Записей: " << count << ".\n";
}

static void viewFileByPath(const char* path, const char* title) {
    if (!checkEventsFile(path, true)) return;
    std::vector<SecurityEvent> v;
    std::string err;
    if (!core::loadEvents(path, v, err)) {
        std::cout << "Ошибка чтения файла " << path << ".\n";
        return;
    }
    if (v.empty()) {
        std::cout << "Файл " << path << " пуст: записей нет.\n";
        return;
    }
    std::cout << "\n" << title << "\n";
    printList(v);
}

void opViewEvents()     { viewFileByPath(EVENTS_FILE,     "Исходный файл (журнал событий):"); }
void opViewSecondFile(){ viewFileByPath(SECONDARY_FILE,  "Второй файл (критические инциденты):"); }

void opAddEvent() {
    if (!checkEventsFile(EVENTS_FILE, true)) return;

    const int id = core::nextId(EVENTS_FILE);

    SecurityEvent ev;
    inputEvent(ev, id);
    core::appendEvent(EVENTS_FILE, ev);
    std::cout << "\nЗапись добавлена. Номер записи: " << ev.id << ".\n";
}

void opEditEvent() {
    if (!checkEventsFile(EVENTS_FILE, false)) return;

    const int id = inputIntInRange("Номер изменяемой записи: ", 1, 1000000);

    SecurityEvent ev;
    long index = -1;
    if (!core::findById(EVENTS_FILE, id, ev, index)) {
        std::cout << "Запись с номером " << id << " не найдена.\n";
        return;
    }

    printEventHeader();
    printEventRow(ev);
    std::cout << "Изменить поле: 1 — дата и время, 2 — IP-адрес, 3 — тип угрозы,\n"
            "               4 — критичность, 5 — статус, 6 — описание\n";
    const int field = inputIntInRange("Номер поля (1-6): ", 1, 6);
    if (!askYesNo("Подтвердите изменение записи (д/н): ")) {
        std::cout << "Операция отменена. Файл не изменён.\n";
        return;
    }

    switch (field) {
        case 1: ev.dateTime = inputDateTimeField(); break;
        case 2: inputIpField(ev.srcIp); break;
        case 3: ev.threatType = inputIntInRange("Новый тип угрозы (1-5): ", 1, 5); break;
        case 4: ev.severity = inputIntInRange("Новая критичность (1-5): ", 1, 5); break;
        case 5: ev.status = inputIntInRange("Новый статус (0-2): ", 0, 2); break;
        case 6: {
            std::string d = inputLine("Новое описание: ", 127);
            strncpy(ev.description, d.c_str(), sizeof(ev.description) - 1);
            ev.description[sizeof(ev.description) - 1] = '\0';
            break;
        }
    }

    core::updateEvent(EVENTS_FILE, index, ev);

    std::cout << "\nЗапись изменена:\n";
    printEventHeader();
    printEventRow(ev);
}

void opDeleteEvent() {
    if (!checkEventsFile(EVENTS_FILE, false)) return;

    const int id = inputIntInRange("Номер удаляемой записи: ", 1, 1000000);
    SecurityEvent ev;
    long index = -1;
    if (!core::findById(EVENTS_FILE, id, ev, index)) {
        std::cout << "Запись с номером " << id << " не найдена.\n";
        return;
    }
    printEventHeader();
    printEventRow(ev);
    if (!askYesNo("Точно удалить эту запись? (д/н): ")) {
        std::cout << "Операция отменена. Файл не изменён.\n";
        return;
    }

    long remaining = 0;
    core::deleteEvent(EVENTS_FILE, id, remaining);

    std::cout << "\nЗапись удалена. Осталось записей: " << remaining << ".\n";
}

void opFindByIp() {
    if (!checkEventsFile(EVENTS_FILE, false)) return;

    char ip[16];
    inputIpField(ip);

    long found = 0;
    core::findByIp(EVENTS_FILE, ip, [&found](const SecurityEvent& ev) {
        if (found == 0) {
            std::cout << "\nСобытия от источника " << ev.srcIp << ":\n";
            printEventHeader();
        }
        printEventRow(ev);
        ++found;
    });
    if (found == 0) std::cout << "Совпадений не найдено.\n";
    else std::cout << "Найдено записей: " << found << ".\n";
}

void opSortEvents() {
    if (!checkEventsFile(EVENTS_FILE, false)) return;

    std::cout << "Сортировать по: 1 — дате и времени, 2 — критичности, 3 — типу угрозы, 4 — IP-адресу\n";
    const int field = inputIntInRange("Номер поля (1-4): ", 1, 4);
    const bool asc = (inputIntInRange("Направление: 1 — по возрастанию, 2 — по убыванию: ", 1, 2) == 1);

    std::vector<SecurityEvent> v;
    std::string err;
    if (!core::loadEvents(EVENTS_FILE, v, err))
        throw std::runtime_error("ошибка чтения файла при сортировке");

    core::sortEvents(v, field, asc);

    std::cout << "\nРезультат сортировки (исходный файл не изменён):\n";
    printList(v);
}

void opFilterEvents() {
    if (!checkEventsFile(EVENTS_FILE, false)) return;

    std::cout << "Фильтровать по: 1 — дате, 2 — критичности, 3 — типу угрозы, 4 — статусу, 5 — IP-адресу\n";
    core::FilterSpec spec;
    spec.field = inputIntInRange("Номер поля (1-5): ", 1, 5);

    if (spec.field == 1) {
        std::cout << "Условие по дате: 1 — события этого дня, 2 — позже, 3 — раньше\n";
        spec.op = inputIntInRange("Условие (1-3): ", 1, 3);
        spec.date = inputDateTimeField() / 10000;
    } else if (spec.field == 5) {
        spec.op = 1;
        inputIpField(spec.ip);
    } else {
        std::cout << "Условие: 1 — равно, 2 — больше, 3 — меньше\n";
        spec.op = inputIntInRange("Условие (1-3): ", 1, 3);
        const int lo = (spec.field == 4) ? 0 : 1;
        spec.value = inputIntInRange("Значение для сравнения: ", lo, 5);
    }

    std::vector<SecurityEvent> v;
    std::string err;
    if (!core::loadEvents(EVENTS_FILE, v, err))
        throw std::runtime_error("ошибка чтения файла при фильтрации");

    const std::vector<SecurityEvent> result = core::filterEvents(v, spec);

    std::cout << "\nРезультат фильтрации (исходный файл не изменён):\n";
    if (result.empty()) {
        std::cout << "Записей, удовлетворяющих условию, нет.\n";
        return;
    }
    printList(result);
}

void opBuildSecondFile() {
    if (!checkEventsFile(EVENTS_FILE, false)) return;

    const long taken = core::buildCritical(EVENTS_FILE, SECONDARY_FILE);

    if (taken == 0)
        std::cout << "\nПодходящих записей нет. Второй файл " << SECONDARY_FILE << " пуст.\n";
    else
        std::cout << "\nВо второй файл " << SECONDARY_FILE << " записано событий: "
             << taken << ". Исходный файл не изменён.\n";
}

void opRespondToIncident() {
    if (!checkEventsFile(EVENTS_FILE, false)) return;

    char ip[16];
    inputIpField(ip);

    const core::RespondResult res = core::respondToIp(EVENTS_FILE, ip);

    std::cout << "\nСводка по источнику " << ip << ": событий — " << res.events
         << ", максимальная критичность — " << res.maxSeverity << ".\n";

    if (res.events == 0) {
        std::cout << "Реагирование не требуется: событий от этого источника нет.\n";
        return;
    }
    if (!res.blocked) {
        std::cout << "Порог реагирования не превышен (нужно " << core::REACT_THRESHOLD
             << " событий или критичность 5). Статусы не изменялись.\n";
        return;
    }

    std::cout << "Порог реагирования превышен -> автоматическая блокировка источника.\n"
         << "Статус «заблокировано» присвоен событиям: " << res.changed << ".\n"
         << "Рекомендация: проверить правила межсетевого экрана для адреса "
         << ip << ".\n";
}

static void printSensorEvents(const sensor::Summary& res) {
    if (res.generated.empty()) return;
    std::cout << "События:\n";
    for (const auto& ev : res.generated) {
        std::cout << "  " << THREAT_NAMES[ev.threatType] << ": " << ev.srcIp
                  << ", критичность " << ev.severity << " — " << ev.description << "\n";
    }
}

void opImportPcap() {
    if (!sensor::isAvailable()) {
        std::cout << "Сенсор недоступен: программа собрана без libpcap.\n";
        return;
    }
    const std::string path = inputLine("Путь к PCAP-файлу: ", 255);
    sensor::Summary res;
    std::string err;
    if (!sensor::importPcap(path, EVENTS_FILE, res, err)) {
        std::cout << "Ошибка PCAP: " << err << "\n";
        return;
    }
    std::cout << "PCAP обработан. Пакетов: " << res.packets
              << ". Событий: " << res.events
              << ". Добавлено в журнал: " << res.appended << ".\n";
    printSensorEvents(res);
}

void opCaptureLive() {
    if (!sensor::isAvailable()) {
        std::cout << "Сенсор недоступен: программа собрана без libpcap.\n";
        return;
    }
    std::string err;
    const std::vector<std::string> names = sensor::interfaces(err);
    if (names.empty()) {
        std::cout << "Ошибка захвата: "
                  << (err.empty() ? "сетевые интерфейсы не найдены" : err) << "\n";
        return;
    }
    std::cout << "Интерфейсы:\n";
    for (std::size_t i = 0; i < names.size(); ++i)
        std::cout << "  " << (i + 1) << ") " << names[i] << "\n";
    const int idx = inputIntInRange("Номер интерфейса: ", 1, static_cast<int>(names.size()));
    const int seconds = inputIntInRange("Длительность захвата, с (1-300): ",
                                        1, sensor::MAX_CAPTURE_SECONDS);
    const std::string& iface = names[static_cast<std::size_t>(idx - 1)];
    std::cout << "Захват с интерфейса " << iface << ", " << seconds << " с...\n";

    sensor::Summary res;
    std::string capErr;
    if (!sensor::captureLive(iface, seconds, EVENTS_FILE, res, capErr)) {
        std::cout << "Ошибка захвата: " << capErr << "\n";
        return;
    }
    std::cout << "Захват завершён. Пакетов: " << res.packets
              << ". Событий: " << res.events
              << ". Добавлено в журнал: " << res.appended << ".\n";
    printSensorEvents(res);
}
