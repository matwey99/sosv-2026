#include "RulesDialog.h"
#include "../sensor.h"

#include <QDialogButtonBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QSpinBox>
#include <QVBoxLayout>

namespace {

QSpinBox* makeSpin(int minV, int maxV, int value) {
    auto* spin = new QSpinBox;
    spin->setRange(minV, maxV);
    spin->setValue(value);
    return spin;
}

}

RulesDialog::RulesDialog(QWidget* parent) : QDialog(parent) {
    setWindowTitle(QStringLiteral("Правила сенсора"));
    setMinimumWidth(520);

    sensor::Rules r;
    std::string err;
    if (!sensor::loadRules("rules.ini", r, err) && !err.empty()) {
        QMessageBox::warning(this, QStringLiteral("Правила сенсора"),
                             QString::fromUtf8(err.c_str()));
    }

    portScanPorts_ = makeSpin(1, 100000, r.portScanPorts);
    portScanWindow_ = makeSpin(1, 86400, r.portScanWindowSec);
    brutePorts_ = new QLineEdit(QString::fromStdString(sensor::formatPortList(r.brutePorts)));
    brutePorts_->setPlaceholderText(QStringLiteral("21,22,23,445,3389"));
    bruteAttempts_ = makeSpin(1, 100000, r.bruteAttempts);
    bruteWindow_ = makeSpin(1, 86400, r.bruteWindowSec);
    synFloodPackets_ = makeSpin(1, 1000000, r.synFloodPackets);
    synFloodWindow_ = makeSpin(1, 86400, r.synFloodWindowSec);
    icmpFloodPackets_ = makeSpin(1, 1000000, r.icmpFloodPackets);
    icmpFloodWindow_ = makeSpin(1, 86400, r.icmpFloodWindowSec);
    c2Ports_ = new QLineEdit(QString::fromStdString(sensor::formatPortList(r.c2Ports)));
    c2Ports_->setPlaceholderText(QStringLiteral("4444,6667,31337"));
    c2Domains_ = new QLineEdit(QString::fromStdString(sensor::formatDomainList(r.c2Domains)));
    c2Domains_->setPlaceholderText(QStringLiteral("example.org, c2.example.net"));
    dnsTunnelNames_ = makeSpin(1, 100000, r.dnsTunnelNames);
    dnsTunnelWindow_ = makeSpin(1, 86400, r.dnsTunnelWindowSec);

    auto* form = new QFormLayout;
    form->addRow(QStringLiteral("Порогов сканирования портов:"), portScanPorts_);
    form->addRow(QStringLiteral("Окно сканирования, с:"), portScanWindow_);
    form->addRow(QStringLiteral("Порты подбора пароля:"), brutePorts_);
    form->addRow(QStringLiteral("Попыток подбора пароля:"), bruteAttempts_);
    form->addRow(QStringLiteral("Окно подбора, с:"), bruteWindow_);
    form->addRow(QStringLiteral("Пакетов SYN-флуда:"), synFloodPackets_);
    form->addRow(QStringLiteral("Окно SYN-флуда, с:"), synFloodWindow_);
    form->addRow(QStringLiteral("Пакетов ICMP-флуда:"), icmpFloodPackets_);
    form->addRow(QStringLiteral("Окно ICMP-флуда, с:"), icmpFloodWindow_);
    form->addRow(QStringLiteral("Порты C2:"), c2Ports_);
    form->addRow(QStringLiteral("Домены C2:"), c2Domains_);
    form->addRow(QStringLiteral("Имён DNS-туннеля:"), dnsTunnelNames_);
    form->addRow(QStringLiteral("Окно DNS-туннеля, с:"), dnsTunnelWindow_);

    auto* hint = new QLabel(
        QStringLiteral("Порты и домены перечисляются через запятую. Настройки сохраняются в rules.ini "
                       "рабочего каталога и применяются к следующему запуску сенсора."));
    hint->setWordWrap(true);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    buttons->button(QDialogButtonBox::Ok)->setText(QStringLiteral("Сохранить"));
    buttons->button(QDialogButtonBox::Cancel)->setText(QStringLiteral("Отмена"));
    connect(buttons, &QDialogButtonBox::accepted, this, &RulesDialog::saveAndAccept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);

    auto* root = new QVBoxLayout(this);
    root->addLayout(form);
    root->addWidget(hint);
    root->addWidget(buttons);
}

void RulesDialog::saveAndAccept() {
    sensor::Rules r;
    r.portScanPorts = portScanPorts_->value();
    r.portScanWindowSec = portScanWindow_->value();
    r.bruteAttempts = bruteAttempts_->value();
    r.bruteWindowSec = bruteWindow_->value();
    r.synFloodPackets = synFloodPackets_->value();
    r.synFloodWindowSec = synFloodWindow_->value();
    r.icmpFloodPackets = icmpFloodPackets_->value();
    r.icmpFloodWindowSec = icmpFloodWindow_->value();
    r.dnsTunnelNames = dnsTunnelNames_->value();
    r.dnsTunnelWindowSec = dnsTunnelWindow_->value();

    std::string err;
    if (!sensor::parsePortList(brutePorts_->text().toStdString(), r.brutePorts, err)) {
        QMessageBox::warning(this, QStringLiteral("Правила сенсора"),
                             QStringLiteral("Порты подбора: ") + QString::fromUtf8(err.c_str()));
        return;
    }
    if (!sensor::parsePortList(c2Ports_->text().toStdString(), r.c2Ports, err)) {
        QMessageBox::warning(this, QStringLiteral("Правила сенсора"),
                             QStringLiteral("Порты C2: ") + QString::fromUtf8(err.c_str()));
        return;
    }
    if (!sensor::parseDomainList(c2Domains_->text().toStdString(), r.c2Domains)) {
        QMessageBox::warning(this, QStringLiteral("Правила сенсора"),
                             QStringLiteral("Домены C2: допустимы латинские буквы, цифры, «.», «-» и «_»."));
        return;
    }
    if (!sensor::saveRules("rules.ini", r, err)) {
        QMessageBox::warning(this, QStringLiteral("Правила сенсора"),
                             QString::fromUtf8(err.c_str()));
        return;
    }
    accept();
}
