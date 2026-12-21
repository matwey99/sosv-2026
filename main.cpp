#include "auth.h"
#include "ops.h"
#include "util.h"

#include <iostream>
#include <stdexcept>

enum class menuCommand : int {
    exit = 0,
    createFile = 1,
    viewEvents = 2,
    addEvent = 3,
    editEvent = 4,
    deleteEvent = 5,
    findByIp = 6,
    sortEvents = 7,
    filterEvents = 8,
    buildSecondFile = 9,
    viewSecondFile = 10,
    respondToIncident = 11,
    importPcap = 12,
    captureLive = 13
};

static void printBanner() {
    std::cout << "==============================================================\n";
    std::cout << "   СИСТЕМА ОБНАРУЖЕНИЯ СЕТЕВЫХ ВТОРЖЕНИЙ\n";
    std::cout << "   И АВТОМАТИЗИРОВАННОГО РЕАГИРОВАНИЯ НА УГРОЗЫ\n";
    std::cout << "   Курсовая работа по дисциплине «Программирование»\n";
    std::cout << "   НГТУ, кафедра «Защита информации», 2026\n";
    std::cout << "==============================================================\n";
}

static void printMenu() {
    std::cout << "\n------------------------- МЕНЮ -------------------------\n"
              << " 1 — создать исходный файл (ввод событий)\n"
              << " 2 — просмотр исходного файла\n"
              << " 3 — добавить запись\n"
              << " 4 — изменить запись\n"
              << " 5 — удалить запись\n"
              << " 6 — поиск по ключу (IP-адрес источника)\n"
              << " 7 — сортировка (просмотр результата)\n"
              << " 8 — фильтрация (просмотр результата)\n"
              << " 9 — сформировать второй файл (критичность >= 4)\n"
              << "10 — просмотр второго файла\n"
              << "11 — реагирование на инцидент (операция по варианту)\n"
              << "12 — импорт трафика из PCAP (сенсор)\n"
              << "13 — захват трафика с интерфейса (сенсор)\n"
              << " 0 — выход\n"
              << "--------------------------------------------------------\n";
}

int main() {
    printBanner();
    try {
        ensureFirstRun();
        if (!loginSession())
            return 0;

        while (true) {
            printMenu();
            const int cmd = inputIntInRange("Команда: ", 0, 13);
            const menuCommand command = static_cast<menuCommand>(cmd);
            try {
                switch (command) {
                    case menuCommand::createFile: opCreateFile(); break;
                    case menuCommand::viewEvents: opViewEvents(); break;
                    case menuCommand::addEvent: opAddEvent(); break;
                    case menuCommand::editEvent: opEditEvent(); break;
                    case menuCommand::deleteEvent: opDeleteEvent(); break;
                    case menuCommand::findByIp: opFindByIp(); break;
                    case menuCommand::sortEvents: opSortEvents(); break;
                    case menuCommand::filterEvents: opFilterEvents(); break;
                    case menuCommand::buildSecondFile: opBuildSecondFile(); break;
                    case menuCommand::viewSecondFile: opViewSecondFile(); break;
                    case menuCommand::respondToIncident: opRespondToIncident(); break;
                    case menuCommand::importPcap: opImportPcap(); break;
                    case menuCommand::captureLive: opCaptureLive(); break;
                    case menuCommand::exit:
                        std::cout << "\nФайлы закрыты. Работа завершена.\n";
                        return 0;
                }
            } catch (const std::exception& e) {
                std::cout << "Ошибка операции: " << e.what() << "\n";
            }
            waitEnter();
        }
    } catch (const std::exception& e) {
        std::cout << "Аварийное завершение: " << e.what() << "\n";
        return 1;
    }
}
