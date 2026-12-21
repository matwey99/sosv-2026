#include "EventDialog.h"

#include <QComboBox>
#include <QDateTimeEdit>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QVBoxLayout>

#include <cstring>

EventDialog::EventDialog(int id, QWidget* parent) : QDialog(parent) {
    event_.id = id;
    event_.dateTime = 0;
    event_.threatType = 1;
    event_.severity = 1;
    event_.status = 0;
    event_.srcIp[0] = '\0';
    event_.description[0] = '\0';
    setWindowTitle(QStringLiteral("Новое событие № %1").arg(id));
    build();
    dt_->setDateTime(QDateTime::currentDateTime());
}

EventDialog::EventDialog(const SecurityEvent& ev, QWidget* parent) : QDialog(parent) {
    event_ = ev;
    setWindowTitle(QStringLiteral("Изменение записи № %1").arg(ev.id));
    build();
    fill(ev);
}

void EventDialog::build() {
    setFixedWidth(440);

    dt_ = new QDateTimeEdit;
    dt_->setDisplayFormat(QStringLiteral("dd.MM.yyyy HH:mm"));
    dt_->setCalendarPopup(true);

    ip_ = new QLineEdit;
    ip_->setObjectName(QStringLiteral("ip"));
    ip_->setMaxLength(15);
    ip_->setPlaceholderText(QStringLiteral("например, 192.168.1.7"));

    type_ = new QComboBox;
    for (int i = 1; i <= 5; ++i) type_->addItem(QString::fromUtf8(THREAT_NAMES[i]));

    sev_ = new QSpinBox;
    sev_->setRange(1, 5);

    status_ = new QComboBox;
    for (int i = 0; i < 3; ++i) status_->addItem(QString::fromUtf8(STATUS_NAMES[i]));

    desc_ = new QLineEdit;
    desc_->setObjectName(QStringLiteral("description"));
    desc_->setMaxLength(127);

    auto* form = new QFormLayout;
    form->addRow(QStringLiteral("Дата и время:"), dt_);
    form->addRow(QStringLiteral("IP-адрес источника:"), ip_);
    form->addRow(QStringLiteral("Тип угрозы:"), type_);
    form->addRow(QStringLiteral("Критичность (1–5):"), sev_);
    form->addRow(QStringLiteral("Статус:"), status_);
    form->addRow(QStringLiteral("Описание:"), desc_);

    error_ = new QLabel;
    error_->setStyleSheet(QStringLiteral("color: #b02828;"));
    error_->setWordWrap(true);
    error_->hide();

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    buttons->button(QDialogButtonBox::Ok)->setText(QStringLiteral("Сохранить"));
    buttons->button(QDialogButtonBox::Cancel)->setText(QStringLiteral("Отмена"));

    auto* root = new QVBoxLayout(this);
    root->addLayout(form);
    root->addWidget(error_);
    root->addWidget(buttons);

    connect(buttons, &QDialogButtonBox::accepted, this, &EventDialog::tryAccept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
}

void EventDialog::fill(const SecurityEvent& ev) {
    uint64_t v = ev.dateTime;
    const int minutes = (int)(v % 100); v /= 100;
    const int hours   = (int)(v % 100); v /= 100;
    const int day     = (int)(v % 100); v /= 100;
    const int month   = (int)(v % 100); v /= 100;
    const int year    = (int)v;
    dt_->setDateTime(QDateTime(QDate(year, month, day), QTime(hours, minutes)));
    ip_->setText(QString::fromUtf8(ev.srcIp));
    type_->setCurrentIndex(ev.threatType - 1);
    sev_->setValue(ev.severity);
    status_->setCurrentIndex(ev.status);
    desc_->setText(QString::fromUtf8(ev.description));
}

void EventDialog::tryAccept() {
    char ip[16];
    if (!parseIp(ip_->text().trimmed().toStdString(), ip)) {
        error_->setText(QStringLiteral("Ошибка: неверный IPv4-адрес (пример: 192.168.1.7)."));
        error_->show();
        return;
    }
    std::strncpy(event_.srcIp, ip, sizeof(event_.srcIp) - 1);
    event_.srcIp[sizeof(event_.srcIp) - 1] = '\0';

    const QDateTime d = dt_->dateTime();
    const uint64_t date = (uint64_t)d.date().year() * 10000ULL
                        + (uint64_t)d.date().month() * 100ULL
                        + (uint64_t)d.date().day();
    event_.dateTime = date * 10000ULL
                    + (uint64_t)d.time().hour() * 100ULL
                    + (uint64_t)d.time().minute();

    event_.threatType = type_->currentIndex() + 1;
    event_.severity = sev_->value();
    event_.status = status_->currentIndex();

    const std::string desc = desc_->text().toStdString();
    std::strncpy(event_.description, desc.c_str(), sizeof(event_.description) - 1);
    event_.description[sizeof(event_.description) - 1] = '\0';

    accept();
}
