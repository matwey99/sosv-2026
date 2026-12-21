#include "auth.h"
#include "ops.h"
#include "util.h"

#include <iostream>
#include <stdexcept>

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
            try {
                switch (cmd) {
                    case 1:  opCreateFile(); break;
                    case 2:  opViewEvents(); break;
                    case 3:  opAddEvent(); break;
                    case 4:  opEditEvent(); break;
                    case 5:  opDeleteEvent(); break;
                    case 6:  opFindByIp(); break;
                    case 7:  opSortEvents(); break;
                    case 8:  opFilterEvents(); break;
                    case 9:  opBuildSecondFile(); break;
                    case 10: opViewSecondFile(); break;
                    case 11: opRespondToIncident(); break;
                    case 12: opImportPcap(); break;
                    case 13: opCaptureLive(); break;
                    case 0:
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
