#include "../gui/LoginDialog.h"
#include "../gui/MainWindow.h"
#include "../gui/EventDialog.h"
#include "../auth.h"
#include "../core.h"
#include "../fileio.h"
#include "../sensor.h"

#include <QAction>
#include <QApplication>
#include <QComboBox>
#include <QDateTimeEdit>
#include <QDialogButtonBox>
#include <QDir>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QSpinBox>
#include <QStatusBar>
#include <QTableView>
#include <QTimer>
#include <QVBoxLayout>

#include <cstdio>
#include <functional>

static int passed = 0, failed = 0;
static QString shotsDir;

static void check(bool ok, const QString& desc) {
    std::printf("  %s  %s\n", ok ? "PASS" : "FAIL", qPrintable(desc));
    ok ? ++passed : ++failed;
}

static void shoot(QWidget* w, const QString& name) {
    const QString path = shotsDir + "/" + name + ".png";
    const bool ok = w->grab().save(path);
    std::printf("  SHOT  %s (%s)\n", qPrintable(name), ok ? "ok" : "ОШИБКА");
    if (!ok) ++failed;
}

class ModalDriver {
public:
    explicit ModalDriver(QList<std::function<bool(QWidget*)>> steps) : steps_(std::move(steps)) {
        timer_.setInterval(15);
        QObject::connect(&timer_, &QTimer::timeout, [this] {
            QWidget* m = QApplication::activeModalWidget();
            if (!m || idx_ >= steps_.size()) return;
            if (m == last_) {
                if (++stuck_ > 400) {
                    std::fprintf(stderr, "TIMEOUT: модальное окно %s не закрылось\n",
                                 m->metaObject()->className());
                    std::exit(3);
                }
                return;
            }
            last_ = m;
            stuck_ = 0;
            if (steps_[idx_](m)) ++idx_;
        });
        timer_.start();
    }
    ~ModalDriver() { timer_.stop(); }
private:
    QList<std::function<bool(QWidget*)>> steps_;
    QTimer timer_;
    int idx_ = 0;
    int stuck_ = 0;
    QWidget* last_ = nullptr;
};

static void fillEventDialog(QWidget* d, const QString& ip, int typeIdx, int sev,
                            int statusIdx, const QString& desc) {
    auto* dt = d->findChild<QDateTimeEdit*>();
    dt->setDateTime(QDateTime(QDate(2026, 11, 27), QTime(13, 5)));
    d->findChild<QLineEdit*>("ip")->setText(ip);
    d->findChild<QLineEdit*>("description")->setText(desc);
    d->findChildren<QComboBox*>()[0]->setCurrentIndex(typeIdx);
    d->findChild<QSpinBox*>()->setValue(sev);
    d->findChildren<QComboBox*>()[1]->setCurrentIndex(statusIdx);
}

static int proxyRowById(QTableView* table, int id) {
    QAbstractItemModel* m = table->model();
    for (int r = 0; r < m->rowCount(); ++r)
        if (m->data(m->index(r, 0)).toInt() == id) return r;
    return -1;
}

static void selectRow(QTableView* table, int row) {
    table->selectionModel()->setCurrentIndex(
        table->model()->index(row, 0),
        QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
}

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    if (argc < 4) {
        std::printf("Использование: gui_smoke <каталог_скриншотов> <каталог_А> <каталог_Б> [каталог_PCAP]\n");
        return 2;
    }
    shotsDir = QString::fromUtf8(argv[1]);
    const QString dirA = QString::fromUtf8(argv[2]);
    const QString dirB = QString::fromUtf8(argv[3]);
    const QString pcapsDir = (argc > 4) ? QString::fromUtf8(argv[4]) : QString();
    QDir().mkpath(shotsDir);

    std::printf("== Фаза А: первый запуск (К01-К03, К10) ==\n");
    QDir::setCurrent(dirA);

    LoginDialog setup;
    setup.show();
    QApplication::processEvents();
    shoot(&setup, "01_login_setup");
    auto setupLines = setup.findChildren<QLineEdit*>();
    setupLines[0]->setText("operator");
    setupLines[1]->setText("Ids2026!");
    setupLines[2]->setText("Ids2026!");
    setup.findChildren<QPushButton*>().first()->click();
    check(setup.result() == QDialog::Accepted, "К01: учётная запись создана");
    check(authFileExists(), "К01: файл учётных данных появился");

    LoginDialog login;
    login.show();
    QApplication::processEvents();
    shoot(&login, "02_login");
    auto loginLines = login.findChildren<QLineEdit*>();
    loginLines[0]->setText("operator");
    loginLines[1]->setText("wrongpass");
    login.findChildren<QPushButton*>().first()->click();
    check(login.result() != QDialog::Accepted, "К02: неверный пароль отклонён");
    bool errShown = false;
    for (QLabel* l : login.findChildren<QLabel*>())
        if (l->text().contains("Осталось попыток: 2")) errShown = true;
    check(errShown, "К02: сообщение об оставшихся попытках");
    shoot(&login, "03_login_error");
    loginLines[1]->setText("Ids2026!");
    login.findChildren<QPushButton*>().first()->click();
    check(login.result() == QDialog::Accepted, "К02: успешный вход");

    MainWindow wA;
    wA.show();
    QApplication::processEvents();
    check(wA.statusBar()->currentMessage().contains("не найден"),
          "К10: отсутствие файла — сообщение в статус-баре");
    shoot(&wA, "04_main_empty");

    {
        ModalDriver driver({
            [](QWidget* m) {
                auto* d = qobject_cast<QDialog*>(m);
                if (!d || !d->findChild<QSpinBox*>()) return false;
                fillEventDialog(d, "10.0.0.5", 0, 3, 0, "Сканирование диапазона портов 1-1024");
                shoot(d, "05_event_dialog");
                d->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Ok)->click();
                return true;
            },
            [](QWidget* m) {
                auto* box = qobject_cast<QMessageBox*>(m);
                if (!box) return false;
                box->button(QMessageBox::No)->click();
                return true;
            },
        });
        QMetaObject::invokeMethod(&wA, "createJournal");
    }
    check(countEvents(EVENTS_FILE) == 1, "К03: журнал создан, 1 запись");
    wA.close();

    std::printf("== Фаза Б: операции с контрольным набором (К04-К12) ==\n");
    QDir::setCurrent(dirB);

    MainWindow w;
    w.show();
    QApplication::processEvents();
    auto* table = w.findChild<QTableView*>();
    check(table->model()->rowCount() == 6, "К04: журнал загружен, 6 записей");
    shoot(&w, "06_main");

    {
        ModalDriver driver({[](QWidget* m) {
            auto* d = qobject_cast<QDialog*>(m);
            if (!d || !d->findChild<QSpinBox*>()) return false;
            fillEventDialog(d, "10.0.0.5", 4, 2, 0, "Подозрительный ICMP-трафик");
            d->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Ok)->click();
            return true;
        }});
        QMetaObject::invokeMethod(&w, "addEvent");
    }
    check(table->model()->rowCount() == 7, "К05: запись добавлена (7)");

    selectRow(table, proxyRowById(table, 2));
    {
        ModalDriver driver({[](QWidget* m) {
            auto* d = qobject_cast<QDialog*>(m);
            if (!d || !d->findChild<QSpinBox*>()) return false;
            shoot(d, "07_edit_dialog");
            d->findChildren<QComboBox*>()[1]->setCurrentIndex(1);
            d->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Ok)->click();
            return true;
        }});
        QMetaObject::invokeMethod(&w, "editEvent");
    }
    {
        SecurityEvent ev; long idx;
        core::findById(EVENTS_FILE, 2, ev, idx);
        check(ev.status == 1, "К05: статус записи 2 изменён на «в обработке»");
    }

    selectRow(table, proxyRowById(table, 7));
    {
        ModalDriver driver({[](QWidget* m) {
            auto* box = qobject_cast<QMessageBox*>(m);
            if (!box) return false;
            shoot(box, "08_delete_confirm");
            box->button(QMessageBox::No)->click();
            return true;
        }});
        QMetaObject::invokeMethod(&w, "deleteEvent");
    }
    check(table->model()->rowCount() == 7, "К05: отмена удаления — файл не изменён (7)");

    selectRow(table, proxyRowById(table, 7));
    {
        ModalDriver driver({[](QWidget* m) {
            auto* box = qobject_cast<QMessageBox*>(m);
            if (!box) return false;
            box->button(QMessageBox::Yes)->click();
            return true;
        }});
        QMetaObject::invokeMethod(&w, "deleteEvent");
    }
    check(table->model()->rowCount() == 6, "К05: запись удалена (6)");

    auto* search = w.findChild<QLineEdit*>();
    search->setText("10.0.0.5");
    QMetaObject::invokeMethod(&w, "searchByIp");
    check(table->model()->rowCount() == 3, "К06: поиск 10.0.0.5 — найдено 3");
    shoot(&w, "09_search");
    search->setText("8.8.8.8");
    {
        ModalDriver driver({[](QWidget* m) {
            auto* box = qobject_cast<QMessageBox*>(m);
            if (!box) return false;
            check(box->text().contains("Совпадений не найдено"), "К06: сообщение об отсутствии совпадений");
            box->defaultButton()->click();
            return true;
        }});
        QMetaObject::invokeMethod(&w, "searchByIp");
    }
    check(table->model()->rowCount() == 6, "К06: после сброса поиска снова 6");

    table->sortByColumn(4, Qt::DescendingOrder);
    QApplication::processEvents();
    check(table->model()->data(table->model()->index(0, 0)).toInt() == 4,
          "К09: сортировка — первая запись №4 (критичность 5)");
    shoot(&w, "10_sort");
    table->sortByColumn(-1, Qt::AscendingOrder);

    {
        ModalDriver driver({[](QWidget* m) {
            auto* d = qobject_cast<QDialog*>(m);
            if (!d || !d->findChild<QSpinBox*>()) return false;
            d->findChild<QSpinBox*>()->setValue(5);
            shoot(d, "11_filter_dialog");
            d->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Ok)->click();
            return true;
        }});
        QMetaObject::invokeMethod(&w, "openFilter");
    }
    check(table->model()->rowCount() == 1, "К09: фильтр критичность=5 — одна запись");
    shoot(&w, "12_filter");
    QMetaObject::invokeMethod(&w, "resetView");
    check(table->model()->rowCount() == 6, "К09: сброс фильтра — снова 6");

    {
        ModalDriver driver({
            [](QWidget* m) {
                auto* d = qobject_cast<QInputDialog*>(m);
                if (!d) return false;
                d->findChild<QLineEdit*>()->setText("10.0.0.5");
                shoot(d, "13_respond_input");
                d->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Ok)->click();
                return true;
            },
            [](QWidget* m) {
                auto* box = qobject_cast<QMessageBox*>(m);
                if (!box) return false;
                check(box->text().contains("присвоен событиям: 3"),
                      "К12: блокировка — статус присвоен 3 событиям");
                shoot(box, "14_respond_result");
                box->defaultButton()->click();
                return true;
            },
        });
        QMetaObject::invokeMethod(&w, "respond");
    }
    {
        SecurityEvent ev; long idx;
        core::findById(EVENTS_FILE, 1, ev, idx);
        check(ev.status == 2, "К12: статус записи 1 — «заблокировано»");
    }
    shoot(&w, "15_main_blocked");

    {
        ModalDriver driver({
            [](QWidget* m) {
                auto* d = qobject_cast<QInputDialog*>(m);
                if (!d) return false;
                d->findChild<QLineEdit*>()->setText("172.16.0.9");
                d->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Ok)->click();
                return true;
            },
            [](QWidget* m) {
                auto* box = qobject_cast<QMessageBox*>(m);
                if (!box) return false;
                check(box->text().contains("Порог реагирования не превышен"),
                      "К12: порог не превышен — статусы не изменялись");
                box->defaultButton()->click();
                return true;
            },
        });
        QMetaObject::invokeMethod(&w, "respond");
    }

    {
        ModalDriver driver({[](QWidget* m) {
            auto* box = qobject_cast<QMessageBox*>(m);
            if (!box) return false;
            check(box->text().contains("записано событий: 2"),
                  "К07: во второй файл отобрано 2 события");
            shoot(box, "16_critical_info");
            box->defaultButton()->click();
            return true;
        }});
        QMetaObject::invokeMethod(&w, "toggleCritical", Q_ARG(bool, true));
    }
    check(table->model()->rowCount() == 2, "К08: просмотр critical.bin — 2 записи");
    shoot(&w, "17_critical_view");
    QMetaObject::invokeMethod(&w, "toggleCritical", Q_ARG(bool, false));
    check(table->model()->rowCount() == 6, "К08: возврат к журналу — 6 записей");

    {
        EventDialog dlg(99);
        dlg.show();
        QApplication::processEvents();
        dlg.findChild<QLineEdit*>("ip")->setText("999.1.1.1");
        dlg.findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Ok)->click();
        check(dlg.result() != QDialog::Accepted, "К10: неверный IP не принимается");
        bool ipErr = false;
        for (QLabel* l : dlg.findChildren<QLabel*>())
            if (l->text().contains("неверный IPv4")) ipErr = true;
        check(ipErr, "К10: сообщение о неверном IPv4-адресе");
        shoot(&dlg, "18_event_invalid_ip");
        dlg.reject();
    }

    if (!pcapsDir.isEmpty() && sensor::isAvailable()) {
        bool hasImport = false, hasCapture = false;
        for (QAction* a : w.findChildren<QAction*>()) {
            if (a->text().startsWith(QStringLiteral("Импорт PCAP"))) hasImport = true;
            if (a->text().startsWith(QStringLiteral("Захват"))) hasCapture = true;
        }
        check(hasImport && hasCapture,
              "Сенсор: действия «Импорт PCAP…» и «Захват…» на тулбаре");
        const QString pcapPath = QDir(pcapsDir).filePath(QStringLiteral("scan.pcap"));
        {
            ModalDriver driver({[](QWidget* m) {
                auto* box = qobject_cast<QMessageBox*>(m);
                if (!box) return false;
                check(box->text().contains("PCAP обработан"), "Сенсор: импорт scan.pcap выполнен");
                shoot(box, "19_import_result");
                box->defaultButton()->click();
                return true;
            }});
            QMetaObject::invokeMethod(&w, "importPcapFile", Q_ARG(QString, pcapPath));
        }
        check(table->model()->rowCount() == 7, "Сенсор: в таблице стало 7 записей");
        shoot(&w, "20_after_import");

        {
            ModalDriver driver({[](QWidget* m) {
                if (auto* d = qobject_cast<QInputDialog*>(m)) {
                    d->reject();
                    return true;
                }
                if (auto* box = qobject_cast<QMessageBox*>(m)) {
                    box->defaultButton()->click();
                    return true;
                }
                return false;
            }});
            QMetaObject::invokeMethod(&w, "captureLiveDialog");
        }
        check(true, "Сенсор: отмена диалога захвата не приводит к падению");
    }

    w.close();
    std::printf("\nИТОГ: PASS=%d FAIL=%d\n", passed, failed);
    return failed ? 1 : 0;
}
