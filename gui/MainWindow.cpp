#include "MainWindow.h"
#include "EventDialog.h"
#include "EventModel.h"
#include "RulesDialog.h"
#include "../auth.h"
#include "../fileio.h"
#include "../sensor.h"
#include "../util.h"

#include <QAction>
#include <QApplication>
#include <QCloseEvent>
#include <QComboBox>
#include <QDateEdit>
#include <QDesktopServices>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIcon>
#include <QInputDialog>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QShortcut>
#include <QSortFilterProxyModel>
#include <QSpinBox>
#include <QStackedWidget>
#include <QStatusBar>
#include <QTableView>
#include <QTextEdit>
#include <QToolBar>
#include <QUrl>
#include <QVBoxLayout>

#include <algorithm>
#include <map>
#include <stdexcept>
#include <utility>

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent) {
    setWindowTitle(QStringLiteral("СОСВ-2026 — журнал событий сетевой безопасности"));
    setWindowIcon(QIcon(QStringLiteral(":/icon.png")));
    resize(1020, 560);
    setUnifiedTitleAndToolBarOnMac(true);

    model_ = new EventModel(this);
    proxy_ = new QSortFilterProxyModel(this);
    proxy_->setSourceModel(model_);
    proxy_->setSortRole(Qt::UserRole);
    proxy_->setFilterKeyColumn(2);

    table_ = new QTableView;
    table_->setModel(proxy_);
    table_->setSortingEnabled(true);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setAlternatingRowColors(true);
    table_->setShowGrid(false);
    table_->verticalHeader()->hide();
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(6, QHeaderView::Stretch);
    table_->sortByColumn(-1, Qt::AscendingOrder);
    setCentralWidget(table_);

    auto* bar = addToolBar(QStringLiteral("Операции"));
    bar->setMovable(false);
    bar->setToolButtonStyle(Qt::ToolButtonTextOnly);

    actCreate_  = bar->addAction(QStringLiteral("Новый журнал"), this, &MainWindow::createJournal);
    actAdd_     = bar->addAction(QStringLiteral("Добавить"), this, &MainWindow::addEvent);
    actEdit_    = bar->addAction(QStringLiteral("Изменить"), this, &MainWindow::editEvent);
    actDelete_  = bar->addAction(QStringLiteral("Удалить"), this, &MainWindow::deleteEvent);
    bar->addSeparator();
    actFilter_  = bar->addAction(QStringLiteral("Фильтр"), this, &MainWindow::openFilter);
    actReset_   = bar->addAction(QStringLiteral("Сброс"), this, &MainWindow::resetView);
    actRespond_ = bar->addAction(QStringLiteral("Реагирование"), this, &MainWindow::respond);
    actCritical_ = bar->addAction(QStringLiteral("Критические ≥ 4"), this, &MainWindow::toggleCritical);
    actCritical_->setCheckable(true);
    bar->addSeparator();
    actImport_ = bar->addAction(QStringLiteral("Импорт PCAP…"), this, &MainWindow::importPcapDialog);
    actCapture_ = bar->addAction(QStringLiteral("Захват…"), this, &MainWindow::captureLiveDialog);
    bar->addSeparator();

    search_ = new QLineEdit;
    search_->setPlaceholderText(QStringLiteral("Поиск по IP-адресу источника…"));
    search_->setFixedWidth(230);
    search_->setClearButtonEnabled(true);
    bar->addWidget(search_);
    connect(search_, &QLineEdit::returnPressed, this, &MainWindow::searchByIp);

    auto* spacer = new QWidget;
    spacer->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    bar->addWidget(spacer);
    actQuit_ = bar->addAction(QStringLiteral("Выход"), this, &QWidget::close);

    actExportCsv_ = new QAction(QStringLiteral("Экспорт CSV…"), this);
    connect(actExportCsv_, &QAction::triggered, this, &MainWindow::exportCsvDialog);
    actRules_ = new QAction(QStringLiteral("Правила сенсора…"), this);
    connect(actRules_, &QAction::triggered, this, &MainWindow::showRulesDialog);
    actAlerts_ = new QAction(QStringLiteral("Открыть alerts.pcap в Wireshark"), this);
    connect(actAlerts_, &QAction::triggered, this, &MainWindow::openAlertsPcap);
    actExportBlocks_ = new QAction(QStringLiteral("Экспорт правил блокировки…"), this);
    connect(actExportBlocks_, &QAction::triggered, this, &MainWindow::exportBlockRulesDialog);
    actSummary_ = new QAction(QStringLiteral("Сводка по журналу"), this);
    connect(actSummary_, &QAction::triggered, this, &MainWindow::showSummary);
    actAbout_ = new QAction(QStringLiteral("О программе"), this);
    connect(actAbout_, &QAction::triggered, this, &MainWindow::showAbout);

    QMenu* fileMenu = menuBar()->addMenu(QStringLiteral("Журнал"));
    fileMenu->addAction(actCreate_);
    fileMenu->addAction(actImport_);
    fileMenu->addAction(actExportCsv_);
    fileMenu->addSeparator();
    fileMenu->addAction(actQuit_);

    QMenu* sensorMenu = menuBar()->addMenu(QStringLiteral("Сенсор"));
    sensorMenu->addAction(actCapture_);
    sensorMenu->addAction(actRules_);
    sensorMenu->addSeparator();
    sensorMenu->addAction(actAlerts_);

    QMenu* toolsMenu = menuBar()->addMenu(QStringLiteral("Сервис"));
    toolsMenu->addAction(actSummary_);
    toolsMenu->addAction(actExportBlocks_);

    QMenu* helpMenu = menuBar()->addMenu(QStringLiteral("Справка"));
    helpMenu->addAction(actAbout_);

    actImport_->setShortcut(QKeySequence::Open);
    actReset_->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_R));
    actQuit_->setShortcut(QKeySequence::Quit);
    auto* findShortcut = new QShortcut(QKeySequence::Find, this);
    connect(findShortcut, &QShortcut::activated, this, [this]() {
        search_->setFocus();
        search_->selectAll();
    });

    connect(table_, &QTableView::doubleClicked, this, &MainWindow::editEvent);

    sensorLabel_ = new QLabel(QStringLiteral("Сенсор: не активен"), this);
    statusBar()->addPermanentWidget(sensorLabel_);
    statusBar()->showMessage(QStringLiteral("Загрузка журнала…"));
    reload();
}

void MainWindow::reload() {
    const char* path = viewCritical_ ? SECONDARY_FILE : EVENTS_FILE;
    std::vector<SecurityEvent> events;
    fileOk_ = false;

    const long n = countEvents(path);
    if (n == -1) {
        model_->setEvents({});
        statusBar()->showMessage(QStringLiteral("Файл %1 не найден. Создайте журнал — кнопка «Новый журнал».")
                                     .arg(QString::fromUtf8(path)));
        updateActions();
        return;
    }
    if (n == -2) {
        model_->setEvents({});
        QMessageBox::warning(this, QStringLiteral("СОСВ-2026"),
                             QStringLiteral("Ошибка: файл %1 не соответствует формату записей.")
                                 .arg(QString::fromUtf8(path)));
        statusBar()->showMessage(QStringLiteral("Файл %1 повреждён.").arg(QString::fromUtf8(path)));
        updateActions();
        return;
    }

    std::string err;
    try {
        if (!core::loadEvents(path, events, err))
            throw std::runtime_error(err);
        if (filterActive_ && !viewCritical_)
            events = core::filterEvents(events, filterSpec_);
    } catch (const std::exception& e) {
        QMessageBox::warning(this, QStringLiteral("СОСВ-2026"),
                             QStringLiteral("Ошибка операции: ") + QString::fromUtf8(e.what()));
        model_->setEvents({});
        updateActions();
        return;
    }

    fileOk_ = true;
    model_->setEvents(events);
    updateStatus();
    updateActions();
}

void MainWindow::updateStatus() {
    QString text = viewCritical_
        ? QStringLiteral("Второй файл critical.bin (критические инциденты)")
        : QStringLiteral("Журнал events.bin");
    long blocked = 0;
    for (const SecurityEvent& ev : model_->events())
        if (ev.status == 2) ++blocked;
    text += QStringLiteral(" · записей: %1 · заблокировано: %2")
                .arg(model_->rowCount()).arg(blocked);
    if (filterActive_ && !viewCritical_)
        text += QStringLiteral(" · фильтр: %1").arg(filterDescription());
    const QString pattern = proxy_->filterRegularExpression().pattern();
    if (!pattern.isEmpty())
        text += QStringLiteral(" · поиск: найдено %1").arg(proxy_->rowCount());
    statusBar()->showMessage(text);
}

void MainWindow::updateActions() {
    const bool canEdit = fileOk_ && !viewCritical_;
    actAdd_->setEnabled(canEdit);
    actEdit_->setEnabled(canEdit && model_->rowCount() > 0);
    actDelete_->setEnabled(canEdit && model_->rowCount() > 0);
    actFilter_->setEnabled(canEdit && model_->rowCount() > 0);
    actRespond_->setEnabled(fileOk_);
    actCritical_->setEnabled(fileOk_ || viewCritical_);
    actReset_->setEnabled(filterActive_ || !proxy_->filterRegularExpression().pattern().isEmpty());
    actExportCsv_->setEnabled(fileOk_);
    actExportBlocks_->setEnabled(fileOk_);
    actSummary_->setEnabled(fileOk_);
    search_->setEnabled(fileOk_);
}

QString MainWindow::filterDescription() const {
    static const char* fields[] = { "дата", "критичность", "тип угрозы", "статус", "IP-адрес" };
    QString value;
    switch (filterSpec_.field) {
        case 1: {
            const uint64_t d = filterSpec_.date;
            value = QStringLiteral("%1.%2.%3")
                        .arg(d % 100, 2, 10, QChar('0'))
                        .arg((d / 100) % 100, 2, 10, QChar('0'))
                        .arg(d / 10000);
            break;
        }
        case 3: value = QString::fromUtf8(THREAT_NAMES[filterSpec_.value]); break;
        case 4: value = QString::fromUtf8(STATUS_NAMES[filterSpec_.value]); break;
        case 5: value = QString::fromUtf8(filterSpec_.ip); break;
        default: value = QString::number(filterSpec_.value);
    }
    const char* ops[] = { "=", ">", "<" };
    const int op = (filterSpec_.field == 1 || filterSpec_.field == 5)
                       ? 0 : filterSpec_.op - 1;
    return QStringLiteral("%1 %2 %3")
        .arg(QString::fromUtf8(fields[filterSpec_.field - 1]))
        .arg(QString::fromUtf8(ops[op]))
        .arg(value);
}

bool MainWindow::selectedId(int& id) {
    const QModelIndex current = table_->selectionModel()->currentIndex();
    if (!current.isValid()) {
        QMessageBox::information(this, QStringLiteral("СОСВ-2026"),
                                 QStringLiteral("Выберите запись в таблице."));
        return false;
    }
    const QModelIndex source = proxy_->mapToSource(current);
    id = model_->eventAt(source.row()).id;
    return true;
}

void MainWindow::createJournal() {
    const long existing = countEvents(EVENTS_FILE);
    if (existing == -2) {
        QMessageBox::warning(this, QStringLiteral("СОСВ-2026"),
                             QStringLiteral("Ошибка: файл events.bin не соответствует формату записей."));
        return;
    }
    if (existing > 0) {
        const auto answer = QMessageBox::question(
            this, QStringLiteral("Новый журнал"),
            QStringLiteral("Файл уже существует (%1 записей). Перезаписать?").arg(existing),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if (answer != QMessageBox::Yes) {
            statusBar()->showMessage(QStringLiteral("Операция отменена. Файл не изменён."));
            return;
        }
    }

    try {
        core::createEmpty(EVENTS_FILE);
    } catch (const std::exception& e) {
        QMessageBox::warning(this, QStringLiteral("СОСВ-2026"),
                             QStringLiteral("Ошибка операции: ") + QString::fromUtf8(e.what()));
        return;
    }

    viewCritical_ = false;
    actCritical_->setChecked(false);
    filterActive_ = false;
    proxy_->setFilterRegularExpression(QRegularExpression());
    reload();

    int id = 1;
    long count = 0;
    while (true) {
        EventDialog dlg(id, this);
        if (dlg.exec() != QDialog::Accepted) break;
        try {
            core::appendEvent(EVENTS_FILE, dlg.value());
        } catch (const std::exception& e) {
            QMessageBox::warning(this, QStringLiteral("СОСВ-2026"),
                                 QStringLiteral("Ошибка операции: ") + QString::fromUtf8(e.what()));
            break;
        }
        ++count;
        ++id;
        reload();
        const auto answer = QMessageBox::question(
            this, QStringLiteral("Новый журнал"),
            QStringLiteral("Ввести ещё событие?"),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::Yes);
        if (answer != QMessageBox::Yes) break;
    }
    statusBar()->showMessage(QStringLiteral("Файл events.bin создан. Записей: %1.").arg(count));
}

void MainWindow::addEvent() {
    const int id = core::nextId(EVENTS_FILE);
    EventDialog dlg(id, this);
    if (dlg.exec() != QDialog::Accepted) {
        statusBar()->showMessage(QStringLiteral("Операция отменена. Файл не изменён."));
        return;
    }
    try {
        core::appendEvent(EVENTS_FILE, dlg.value());
    } catch (const std::exception& e) {
        QMessageBox::warning(this, QStringLiteral("СОСВ-2026"),
                             QStringLiteral("Ошибка операции: ") + QString::fromUtf8(e.what()));
        return;
    }
    reload();
    statusBar()->showMessage(QStringLiteral("Запись добавлена. Номер записи: %1.").arg(id));
}

void MainWindow::editEvent() {
    int id = 0;
    if (!selectedId(id)) return;

    SecurityEvent ev;
    long index = -1;
    if (!core::findById(EVENTS_FILE, id, ev, index)) {
        QMessageBox::warning(this, QStringLiteral("СОСВ-2026"),
                             QStringLiteral("Запись с номером %1 не найдена.").arg(id));
        reload();
        return;
    }

    EventDialog dlg(ev, this);
    if (dlg.exec() != QDialog::Accepted) {
        statusBar()->showMessage(QStringLiteral("Операция отменена. Файл не изменён."));
        return;
    }
    SecurityEvent updated = dlg.value();
    updated.id = id;
    try {
        core::updateEvent(EVENTS_FILE, index, updated);
    } catch (const std::exception& e) {
        QMessageBox::warning(this, QStringLiteral("СОСВ-2026"),
                             QStringLiteral("Ошибка операции: ") + QString::fromUtf8(e.what()));
        return;
    }
    reload();
    statusBar()->showMessage(QStringLiteral("Запись изменена: № %1.").arg(id));
}

void MainWindow::deleteEvent() {
    int id = 0;
    if (!selectedId(id)) return;

    SecurityEvent ev;
    long index = -1;
    if (!core::findById(EVENTS_FILE, id, ev, index)) {
        QMessageBox::warning(this, QStringLiteral("СОСВ-2026"),
                             QStringLiteral("Запись с номером %1 не найдена.").arg(id));
        reload();
        return;
    }

    const auto answer = QMessageBox::question(
        this, QStringLiteral("Удаление записи"),
        QStringLiteral("Точно удалить эту запись?\n\n№ %1 · %2 · %3 · критичность %4")
            .arg(ev.id)
            .arg(QString::fromStdString(dateTimeToString(ev.dateTime)))
            .arg(QString::fromUtf8(ev.srcIp))
            .arg(ev.severity),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (answer != QMessageBox::Yes) {
        statusBar()->showMessage(QStringLiteral("Операция отменена. Файл не изменён."));
        return;
    }

    long remaining = 0;
    try {
        core::deleteEvent(EVENTS_FILE, id, remaining);
    } catch (const std::exception& e) {
        QMessageBox::warning(this, QStringLiteral("СОСВ-2026"),
                             QStringLiteral("Ошибка операции: ") + QString::fromUtf8(e.what()));
        return;
    }
    reload();
    statusBar()->showMessage(QStringLiteral("Запись удалена. Осталось записей: %1.").arg(remaining));
}

void MainWindow::searchByIp() {
    const QString text = search_->text().trimmed();
    if (text.isEmpty()) {
        proxy_->setFilterRegularExpression(QRegularExpression());
        updateStatus();
        updateActions();
        return;
    }
    char ip[16];
    if (!parseIp(text.toStdString(), ip)) {
        QMessageBox::warning(this, QStringLiteral("Поиск"),
                             QStringLiteral("Ошибка: неверный IPv4-адрес (пример: 192.168.1.7)."));
        return;
    }

    const QString pattern = QStringLiteral("^%1$")
                                .arg(QRegularExpression::escape(QString::fromUtf8(ip)));
    proxy_->setFilterRegularExpression(QRegularExpression(pattern));
    if (proxy_->rowCount() == 0) {
        proxy_->setFilterRegularExpression(QRegularExpression());
        QMessageBox::information(this, QStringLiteral("Поиск"),
                                 QStringLiteral("Совпадений не найдено."));
    }
    updateStatus();
    updateActions();
}

void MainWindow::openFilter() {
    QDialog dlg(this);
    dlg.setWindowTitle(QStringLiteral("Фильтрация записей"));
    dlg.setFixedWidth(380);

    auto* field = new QComboBox;
    field->addItems({ QStringLiteral("дате"), QStringLiteral("критичности"),
                      QStringLiteral("типу угрозы"), QStringLiteral("статусу"),
                      QStringLiteral("IP-адресу") });
    field->setCurrentIndex(1);

    auto* op = new QComboBox;
    auto* value = new QStackedWidget;

    auto* date = new QDateEdit(QDate::currentDate());
    date->setDisplayFormat(QStringLiteral("dd.MM.yyyy"));
    date->setCalendarPopup(true);
    auto* sev = new QSpinBox;
    sev->setRange(1, 5);
    auto* type = new QComboBox;
    for (int i = 1; i <= 5; ++i) type->addItem(QString::fromUtf8(THREAT_NAMES[i]));
    auto* status = new QComboBox;
    for (int i = 0; i < 3; ++i) status->addItem(QString::fromUtf8(STATUS_NAMES[i]));
    auto* ip = new QLineEdit;
    ip->setMaxLength(15);
    ip->setPlaceholderText(QStringLiteral("например, 192.168.1.7"));

    value->addWidget(date);
    value->addWidget(sev);
    value->addWidget(type);
    value->addWidget(status);
    value->addWidget(ip);

    auto syncField = [&]() {
        const int f = field->currentIndex();
        value->setCurrentIndex(f);
        op->clear();
        if (f == 0) op->addItems({ QStringLiteral("события этого дня"),
                                   QStringLiteral("позже"), QStringLiteral("раньше") });
        else if (f == 4) op->addItem(QStringLiteral("равно"));
        else op->addItems({ QStringLiteral("равно"), QStringLiteral("больше"),
                            QStringLiteral("меньше") });
    };
    syncField();
    connect(field, &QComboBox::currentIndexChanged, &dlg, [&](int) { syncField(); });

    auto* form = new QFormLayout;
    form->addRow(QStringLiteral("Фильтровать по:"), field);
    form->addRow(QStringLiteral("Условие:"), op);
    form->addRow(QStringLiteral("Значение:"), value);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    buttons->button(QDialogButtonBox::Ok)->setText(QStringLiteral("Применить"));
    buttons->button(QDialogButtonBox::Cancel)->setText(QStringLiteral("Отмена"));

    auto* root = new QVBoxLayout(&dlg);
    root->addLayout(form);
    root->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);

    if (dlg.exec() != QDialog::Accepted) return;

    core::FilterSpec spec;
    spec.field = field->currentIndex() + 1;
    spec.op = op->currentIndex() + 1;
    switch (spec.field) {
        case 1: {
            const QDate d = date->date();
            spec.date = (uint64_t)d.year() * 10000ULL
                      + (uint64_t)d.month() * 100ULL + (uint64_t)d.day();
            break;
        }
        case 2: spec.value = sev->value(); break;
        case 3: spec.value = type->currentIndex() + 1; break;
        case 4: spec.value = status->currentIndex(); break;
        case 5:
            if (!parseIp(ip->text().trimmed().toStdString(), spec.ip)) {
                QMessageBox::warning(this, QStringLiteral("Фильтрация"),
                                     QStringLiteral("Ошибка: неверный IPv4-адрес (пример: 192.168.1.7)."));
                return;
            }
            break;
    }

    filterSpec_ = spec;
    filterActive_ = true;
    reload();
    if (model_->rowCount() == 0)
        QMessageBox::information(this, QStringLiteral("Фильтрация"),
                                 QStringLiteral("Записей, удовлетворяющих условию, нет."));
}

void MainWindow::resetView() {
    filterActive_ = false;
    proxy_->setFilterRegularExpression(QRegularExpression());
    search_->clear();
    reload();
}

void MainWindow::respond() {
    bool ok = false;
    const QString text = QInputDialog::getText(
        this, QStringLiteral("Реагирование на инцидент"),
        QStringLiteral("IP-адрес источника (например, 192.168.1.7):"),
        QLineEdit::Normal, QString(), &ok);
    if (!ok || text.trimmed().isEmpty()) return;

    char ip[16];
    if (!parseIp(text.trimmed().toStdString(), ip)) {
        QMessageBox::warning(this, QStringLiteral("Реагирование"),
                             QStringLiteral("Ошибка: неверный IPv4-адрес (пример: 192.168.1.7)."));
        return;
    }

    if (viewCritical_) {
        viewCritical_ = false;
        actCritical_->setChecked(false);
    }

    core::RespondResult res;
    try {
        res = core::respondToIp(EVENTS_FILE, ip);
    } catch (const std::exception& e) {
        QMessageBox::warning(this, QStringLiteral("СОСВ-2026"),
                             QStringLiteral("Ошибка операции: ") + QString::fromUtf8(e.what()));
        return;
    }

    QString report = QStringLiteral("Сводка по источнику %1: событий — %2, максимальная критичность — %3.")
                         .arg(QString::fromUtf8(ip)).arg(res.events).arg(res.maxSeverity);
    if (res.events == 0) {
        report += QStringLiteral("\nРеагирование не требуется: событий от этого источника нет.");
    } else if (!res.blocked) {
        report += QStringLiteral("\nПорог реагирования не превышен (нужно %1 событий или критичность 5). "
                                 "Статусы не изменялись.").arg(core::REACT_THRESHOLD);
    } else {
        report += QStringLiteral("\nПорог реагирования превышен -> автоматическая блокировка источника.\n"
                                 "Статус «заблокировано» присвоен событиям: %1.\n"
                                 "Рекомендация: проверить правила межсетевого экрана для адреса %2.")
                      .arg(res.changed).arg(QString::fromUtf8(ip));
    }
    QMessageBox::information(this, QStringLiteral("Реагирование на инцидент"), report);
    reload();
}

void MainWindow::toggleCritical(bool on) {
    if (on) {
        const long n = countEvents(EVENTS_FILE);
        if (n <= 0) {
            QMessageBox::warning(this, QStringLiteral("Критические инциденты"),
                                 n == -1 ? QStringLiteral("Ошибка: файл events.bin не найден. Сначала создайте его.")
                                         : QStringLiteral("Файл events.bin пуст: записей нет."));
            actCritical_->setChecked(false);
            return;
        }
        long taken = 0;
        try {
            taken = core::buildCritical(EVENTS_FILE, SECONDARY_FILE);
        } catch (const std::exception& e) {
            QMessageBox::warning(this, QStringLiteral("СОСВ-2026"),
                                 QStringLiteral("Ошибка операции: ") + QString::fromUtf8(e.what()));
            actCritical_->setChecked(false);
            return;
        }
        viewCritical_ = true;
        filterActive_ = false;
        proxy_->setFilterRegularExpression(QRegularExpression());
        reload();
        QMessageBox::information(
            this, QStringLiteral("Критические инциденты"),
            taken == 0
                ? QStringLiteral("Подходящих записей нет. Второй файл critical.bin пуст.")
                : QStringLiteral("Во второй файл critical.bin записано событий: %1. "
                                 "Исходный файл не изменён.").arg(taken));
    } else {
        viewCritical_ = false;
        reload();
    }
    updateActions();
}

static QString sensorSummaryText(const sensor::Summary& res, const QString& header) {
    QString text = QStringLiteral("%1 Пакетов: %2. Событий: %3. Добавлено в журнал: %4.")
                       .arg(header).arg(res.packets).arg(res.events).arg(res.appended);
    if (!res.generated.empty()) {
        text += QStringLiteral("\n\nСобытия:");
        for (const auto& ev : res.generated) {
            text += QStringLiteral("\n  %1: %2, критичность %3 — %4")
                        .arg(QString::fromUtf8(THREAT_NAMES[ev.threatType]))
                        .arg(QString::fromUtf8(ev.srcIp))
                        .arg(ev.severity)
                        .arg(QString::fromUtf8(ev.description));
        }
    }
    return text;
}

void MainWindow::importPcapDialog() {
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("Импорт трафика из PCAP"), QString(),
        QStringLiteral("PCAP-файлы (*.pcap *.cap);;Все файлы (*)"));
    if (path.isEmpty()) return;
    importPcapFile(path);
}

void MainWindow::importPcapFile(const QString& path) {
    if (!sensor::isAvailable()) {
        QMessageBox::warning(this, QStringLiteral("Импорт PCAP"),
                             QStringLiteral("Сенсор недоступен: программа собрана без libpcap."));
        return;
    }
    sensor::Summary res;
    std::string err;
    if (!sensor::importPcap(path.toStdString(), EVENTS_FILE, res, err)) {
        QMessageBox::warning(this, QStringLiteral("Импорт PCAP"),
                             QStringLiteral("Ошибка PCAP: ") + QString::fromUtf8(err.c_str()));
        return;
    }
    viewCritical_ = false;
    actCritical_->setChecked(false);
    reload();
    sensorLabel_->setText(QStringLiteral("Сенсор: не активен · PCAP: %1 пакетов · %2 событий")
                              .arg(res.packets).arg(res.events));
    QMessageBox::information(this, QStringLiteral("Импорт PCAP"),
                             sensorSummaryText(res, QStringLiteral("PCAP обработан.")));
}

void MainWindow::captureLiveDialog() {
    if (!sensor::isAvailable()) {
        QMessageBox::warning(this, QStringLiteral("Захват трафика"),
                             QStringLiteral("Сенсор недоступен: программа собрана без libpcap."));
        return;
    }
    std::string err;
    const std::vector<std::string> names = sensor::interfaces(err);
    if (names.empty()) {
        const std::string reason = err.empty() ? "сетевые интерфейсы не найдены" : err;
        QMessageBox::warning(this, QStringLiteral("Захват трафика"),
                             QStringLiteral("Ошибка захвата: ") + QString::fromUtf8(reason.c_str()));
        return;
    }
    QStringList items;
    for (const std::string& n : names) items << QString::fromStdString(n);
    bool ok = false;
    const QString iface = QInputDialog::getItem(
        this, QStringLiteral("Захват трафика"), QStringLiteral("Сетевой интерфейс:"),
        items, 0, false, &ok);
    if (!ok || iface.isEmpty()) return;
    const int seconds = QInputDialog::getInt(
        this, QStringLiteral("Захват трафика"),
        QStringLiteral("Длительность захвата, с (1-300):"), 15, 1,
        sensor::MAX_CAPTURE_SECONDS, 1, &ok);
    if (!ok) return;
    captureFromInterface(iface, seconds);
}

void MainWindow::captureFromInterface(const QString& iface, int seconds) {
    if (captureWin_ && !captureWin_->isFinished()) {
        captureWin_->raise();
        captureWin_->activateWindow();
        return;
    }
    if (captureWin_) {
        captureWin_->close();
        captureWin_ = nullptr;
    }
    auto* win = new CaptureWindow(iface, seconds, nullptr);
    win->setAttribute(Qt::WA_DeleteOnClose, true);
    captureWin_ = win;
    setEnabled(false);
    win->show();
    win->raise();
    statusBar()->showMessage(QStringLiteral("Захват с интерфейса %1, %2 с...")
                                 .arg(iface).arg(seconds));
    sensor::Summary res;
    std::string err;
    long seenPackets = 0;
    sensorLabel_->setText(QStringLiteral("Сенсор: %1 · 0 пакетов · 0 событий").arg(iface));
    const bool captured = sensor::captureLive(
        iface.toStdString(), seconds, EVENTS_FILE, res, err,
        [win]() {
            QCoreApplication::processEvents();
            return !win->stopRequested();
        },
        [this, win, iface, &res, &seenPackets](const sensor::PacketRecord& rec) {
            win->addPacket(rec);
            ++seenPackets;
            if (seenPackets % 25 == 1)
                sensorLabel_->setText(QStringLiteral("Сенсор: %1 · %2 пакетов · %3 событий")
                                          .arg(iface).arg(seenPackets).arg(res.events));
        });
    QCoreApplication::processEvents();
    setEnabled(true);
    if (captured) {
        viewCritical_ = false;
        actCritical_->setChecked(false);
        reload();
    }
    const QString error = captured
        ? QString()
        : QStringLiteral("Ошибка захвата: ") + QString::fromUtf8(err.c_str());
    win->finishCapture(res, error);
    sensorLabel_->setText(QStringLiteral("Сенсор: не активен · %1: %2 пакетов · %3 событий")
                              .arg(iface).arg(res.packets).arg(res.events));
    statusBar()->showMessage(captured
        ? QStringLiteral("Захват завершён. Пакетов: %1. Событий: %2.")
              .arg(res.packets).arg(res.events)
        : QStringLiteral("Ошибка захвата."));
}

void MainWindow::showRulesDialog() {
    RulesDialog dlg(this);
    if (dlg.exec() != QDialog::Accepted) return;
    reload();
    statusBar()->showMessage(QStringLiteral("Правила сенсора сохранены в rules.ini."), 4000);
}

void MainWindow::openAlertsPcap() {
    const QString path = QFileInfo(QStringLiteral("alerts.pcap")).absoluteFilePath();
    if (!QFileInfo::exists(path)) {
        QMessageBox::information(
            this, QStringLiteral("alerts.pcap"),
            QStringLiteral("Файл alerts.pcap ещё не создан. Импортируйте PCAP или выполните захват, "
                           "чтобы сработало хотя бы одно правило."));
        return;
    }
#if defined(Q_OS_MACOS)
    bool started = QProcess::startDetached(QStringLiteral("open"),
                                           { QStringLiteral("-a"), QStringLiteral("Wireshark"), path });
#else
    bool started = QProcess::startDetached(QStringLiteral("wireshark"), { path });
#endif
    if (!started)
        started = QDesktopServices::openUrl(QUrl::fromLocalFile(path));
    if (!started)
        QMessageBox::warning(this, QStringLiteral("alerts.pcap"),
                             QStringLiteral("Не удалось открыть файл: ") + path);
}

void MainWindow::exportCsvDialog() {
    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("Экспорт журнала в CSV"), QStringLiteral("events.csv"),
        QStringLiteral("CSV-файлы (*.csv);;Все файлы (*)"));
    if (path.isEmpty()) return;
    std::string err;
    if (!core::exportCsv(EVENTS_FILE, path.toStdString(), err)) {
        QMessageBox::warning(this, QStringLiteral("Экспорт CSV"),
                             QStringLiteral("Ошибка экспорта: ") + QString::fromUtf8(err.c_str()));
        return;
    }
    QMessageBox::information(this, QStringLiteral("Экспорт CSV"),
                             QStringLiteral("Журнал экспортирован в CSV:\n") + path);
}

void MainWindow::exportBlockRulesDialog() {
    const std::vector<std::string> ips = core::blockedIps(EVENTS_FILE);
    if (ips.empty()) {
        QMessageBox::information(
            this, QStringLiteral("Экспорт правил блокировки"),
            QStringLiteral("В журнале нет записей со статусом «заблокировано». "
                           "Сначала выполните реагирование на инцидент."));
        return;
    }
    QDialog dlg(this);
    dlg.setWindowTitle(QStringLiteral("Экспорт правил блокировки"));
    auto* format = new QComboBox(&dlg);
    format->addItems({ QStringLiteral("nftables (nft)"), QStringLiteral("pf (macOS)"),
                       QStringLiteral("iptables") });
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    auto* root = new QVBoxLayout(&dlg);
    root->addWidget(new QLabel(QStringLiteral("Заблокированных адресов: %1").arg(ips.size()), &dlg));
    root->addWidget(new QLabel(QStringLiteral("Формат правил:"), &dlg));
    root->addWidget(format);
    root->addWidget(buttons);
    if (dlg.exec() != QDialog::Accepted) return;

    QString fmt;
    QString suggested;
    if (format->currentIndex() == 1) { fmt = QStringLiteral("pf"); suggested = QStringLiteral("sosv_block.pf"); }
    else if (format->currentIndex() == 2) { fmt = QStringLiteral("iptables"); suggested = QStringLiteral("sosv_block.sh"); }
    else { fmt = QStringLiteral("nft"); suggested = QStringLiteral("sosv_block.nft"); }

    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("Сохранить правила блокировки"), suggested,
        QStringLiteral("Все файлы (*)"));
    if (path.isEmpty()) return;
    std::string err;
    if (!core::exportBlockRules(EVENTS_FILE, fmt.toStdString(), path.toStdString(), err)) {
        QMessageBox::warning(this, QStringLiteral("Экспорт правил блокировки"),
                             QStringLiteral("Ошибка экспорта: ") + QString::fromUtf8(err.c_str()));
        return;
    }
    QString apply;
    if (fmt == QStringLiteral("nft"))
        apply = QStringLiteral("sudo nft -f \"%1\"").arg(path);
    else if (fmt == QStringLiteral("pf"))
        apply = QStringLiteral("sudo pfctl -f \"%1\"").arg(path);
    else
        apply = QStringLiteral("sudo sh \"%1\"").arg(path);
    QMessageBox::information(
        this, QStringLiteral("Экспорт правил блокировки"),
        QStringLiteral("Сохранено адресов: %1\nФайл: %2\n\nКоманда применения:\n%3")
            .arg(ips.size()).arg(path).arg(apply));
}

void MainWindow::showSummary() {
    std::vector<SecurityEvent> events;
    std::string err;
    if (!core::loadEvents(EVENTS_FILE, events, err)) {
        QMessageBox::warning(this, QStringLiteral("Сводка по журналу"),
                             QStringLiteral("Не удалось загрузить журнал: ") + QString::fromUtf8(err.c_str()));
        return;
    }
    int byType[6] = {};
    int bySeverity[6] = {};
    int byStatus[3] = {};
    std::map<std::string, int> byIp;
    for (const SecurityEvent& ev : events) {
        if (ev.threatType >= 1 && ev.threatType <= 5) ++byType[ev.threatType];
        if (ev.severity >= 1 && ev.severity <= 5) ++bySeverity[ev.severity];
        if (ev.status >= 0 && ev.status <= 2) ++byStatus[ev.status];
        ++byIp[ev.srcIp];
    }
    QString text = QStringLiteral("Файл events.bin\nВсего записей: %1\n\nПо типам угроз:\n").arg(events.size());
    for (int i = 1; i <= 5; ++i)
        text += QStringLiteral("  %1: %2\n").arg(QString::fromUtf8(THREAT_NAMES[i])).arg(byType[i]);
    text += QStringLiteral("\nПо критичности:\n");
    for (int i = 1; i <= 5; ++i)
        text += QStringLiteral("  %1: %2\n").arg(i).arg(bySeverity[i]);
    text += QStringLiteral("\nПо статусам:\n");
    for (int i = 0; i <= 2; ++i)
        text += QStringLiteral("  %1: %2\n").arg(QString::fromUtf8(STATUS_NAMES[i])).arg(byStatus[i]);
    std::vector<std::pair<std::string, int>> ips(byIp.begin(), byIp.end());
    std::sort(ips.begin(), ips.end(), [](const auto& a, const auto& b) {
        if (a.second != b.second) return a.second > b.second;
        return a.first < b.first;
    });
    text += QStringLiteral("\nТоп-5 источников:\n");
    const int top = std::min<int>(5, static_cast<int>(ips.size()));
    for (int i = 0; i < top; ++i)
        text += QStringLiteral("  %1 — %2\n").arg(QString::fromStdString(ips[static_cast<std::size_t>(i)].first))
                    .arg(ips[static_cast<std::size_t>(i)].second);

    QDialog dlg(this);
    dlg.setWindowTitle(QStringLiteral("Сводка по журналу"));
    dlg.resize(480, 460);
    auto* view = new QTextEdit(&dlg);
    view->setReadOnly(true);
    view->setPlainText(text);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, &dlg);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    auto* root = new QVBoxLayout(&dlg);
    root->addWidget(view);
    root->addWidget(buttons);
    dlg.exec();
}

void MainWindow::showAbout() {
    QMessageBox box(this);
    box.setWindowTitle(QStringLiteral("О программе"));
    box.setIconPixmap(QIcon(QStringLiteral(":/icon.png")).pixmap(64, 64));
    box.setTextFormat(Qt::RichText);
    box.setText(QStringLiteral(
        "<h3>СОСВ-2026 — версия 1.0</h3>"
        "<p>Система обнаружения сетевых вторжений и автоматизированного реагирования на угрозы.</p>"
        "<p>Назначение: пассивный мониторинг локального сегмента, разбор PCAP и live-трафика, "
        "журнал инцидентов, доказательства в alerts.pcap и подготовка правил блокировки.</p>"
        "<p>Технологии: C++17, Qt 6 Widgets, libpcap, GNU Make / CMake.</p>"
        "<p>Учебный проект НГТУ, кафедра «Защита информации».</p>"));
    box.exec();
}

void MainWindow::closeEvent(QCloseEvent* event) {
    if (captureWin_) {
        captureWin_->close();
        captureWin_ = nullptr;
    }
    QMainWindow::closeEvent(event);
}
