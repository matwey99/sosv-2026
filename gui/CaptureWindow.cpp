#include "CaptureWindow.h"

#include <QCloseEvent>
#include <QColor>
#include <QDateTime>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>

namespace {

const int kMaxRows = 5000;

QString timeText(double ts) {
    const qint64 ms = static_cast<qint64>(ts * 1000.0 + 0.5);
    return QDateTime::fromMSecsSinceEpoch(ms).toString(QStringLiteral("HH:mm:ss.zzz"));
}

QString flagsText(unsigned flags) {
    if (flags == 0) return QStringLiteral("нет флагов");
    QStringList parts;
    if (flags & 0x01) parts << QStringLiteral("FIN");
    if (flags & 0x02) parts << QStringLiteral("SYN");
    if (flags & 0x04) parts << QStringLiteral("RST");
    if (flags & 0x08) parts << QStringLiteral("PSH");
    if (flags & 0x10) parts << QStringLiteral("ACK");
    if (flags & 0x20) parts << QStringLiteral("URG");
    return parts.join(QStringLiteral(", "));
}

QString protocolName(const sensor::PacketRecord& rec) {
    if (!rec.ipv4) return QStringLiteral("—");
    if (rec.protocol == 6) return QStringLiteral("TCP");
    if (rec.protocol == 17) return QStringLiteral("UDP");
    if (rec.protocol == 1) return QStringLiteral("ICMP");
    return QStringLiteral("IPv4");
}

QString packetInfo(const sensor::PacketRecord& rec) {
    if (!rec.ipv4) return QStringLiteral("—");
    if (rec.protocol == 6)
        return QStringLiteral("%1 → %2 [%3]")
            .arg(rec.srcPort).arg(rec.dstPort).arg(flagsText(rec.tcpFlags));
    if (rec.protocol == 17)
        return QStringLiteral("%1 → %2").arg(rec.srcPort).arg(rec.dstPort);
    if (rec.protocol == 1) {
        if (rec.icmpType == 8 && rec.icmpCode == 0)
            return QStringLiteral("Echo (ping) request");
        if (rec.icmpType == 0 && rec.icmpCode == 0)
            return QStringLiteral("Echo (ping) reply");
        return QStringLiteral("Тип %1, код %2").arg(rec.icmpType).arg(rec.icmpCode);
    }
    return QStringLiteral("Протокол %1").arg(rec.protocol);
}

}

CaptureWindow::CaptureWindow(const QString& iface, int seconds, QWidget* parent)
    : QDialog(parent), iface_(iface) {
    setWindowTitle(QStringLiteral("Захват трафика — %1").arg(iface));
    resize(1060, 600);

    table_ = new QTableWidget(0, 8, this);
    table_->setHorizontalHeaderLabels({ QStringLiteral("№"), QStringLiteral("Время"),
                                        QStringLiteral("Источник"), QStringLiteral("Назначение"),
                                        QStringLiteral("Протокол"), QStringLiteral("Длина"),
                                        QStringLiteral("Правило"), QStringLiteral("Информация") });
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setAlternatingRowColors(true);
    table_->setShowGrid(false);
    table_->verticalHeader()->hide();
    table_->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(7, QHeaderView::Stretch);

    status_ = new QLabel(this);
    stopBtn_ = new QPushButton(QStringLiteral("Остановить"), this);
    closeBtn_ = new QPushButton(QStringLiteral("Закрыть"), this);
    closeBtn_->setEnabled(false);
    connect(stopBtn_, &QPushButton::clicked, this, [this]() {
        stopRequested_ = true;
        stopBtn_->setEnabled(false);
        status_->setText(QStringLiteral("Остановка захвата…"));
    });
    connect(closeBtn_, &QPushButton::clicked, this, &QWidget::close);

    auto* bottom = new QHBoxLayout;
    bottom->addWidget(status_, 1);
    bottom->addWidget(stopBtn_);
    bottom->addWidget(closeBtn_);
    auto* root = new QVBoxLayout(this);
    root->addWidget(table_, 1);
    root->addLayout(bottom);

    status_->setText(QStringLiteral("Захват с интерфейса %1, %2 с… Пакетов: 0")
                         .arg(iface).arg(seconds));
}

void CaptureWindow::addPacket(const sensor::PacketRecord& rec) {
    ++packets_;
    if (shown_ < kMaxRows) {
        const int row = table_->rowCount();
        table_->insertRow(row);
        table_->setItem(row, 0, new QTableWidgetItem(QString::number(rec.number)));
        table_->setItem(row, 1, new QTableWidgetItem(timeText(rec.ts)));
        table_->setItem(row, 2, new QTableWidgetItem(
            rec.ipv4 ? QString::fromUtf8(rec.srcIp) : QStringLiteral("—")));
        table_->setItem(row, 3, new QTableWidgetItem(
            rec.ipv4 ? QString::fromUtf8(rec.dstIp) : QStringLiteral("—")));
        table_->setItem(row, 4, new QTableWidgetItem(protocolName(rec)));
        table_->setItem(row, 5, new QTableWidgetItem(QString::number(rec.length)));
        table_->setItem(row, 6, new QTableWidgetItem(
            rec.rule[0] != '\0' ? QString::fromUtf8(rec.rule) : QStringLiteral("—")));
        table_->setItem(row, 7, new QTableWidgetItem(packetInfo(rec)));
        if (rec.alert) {
            const QColor bg(255, 232, 204);
            for (int c = 0; c < table_->columnCount(); ++c)
                if (QTableWidgetItem* item = table_->item(row, c)) item->setBackground(bg);
        }
        ++shown_;
        if (shown_ % 25 == 0) table_->scrollToBottom();
    } else {
        ++hidden_;
    }
    if (packets_ % 25 == 1) {
        setWindowTitle(QStringLiteral("Захват трафика — %1 · пакетов: %2")
                           .arg(iface_).arg(packets_));
        status_->setText(QStringLiteral("Захват с интерфейса %1… Пакетов: %2")
                             .arg(iface_).arg(packets_));
    }
}

void CaptureWindow::finishCapture(const sensor::Summary& res, const QString& error) {
    finished_ = true;
    stopBtn_->setEnabled(false);
    closeBtn_->setEnabled(true);
    if (!error.isEmpty()) {
        status_->setText(error);
    } else {
        QString text = QStringLiteral("Захват завершён. Пакетов: %1. Событий: %2. Добавлено в журнал: %3.")
                           .arg(res.packets).arg(res.events).arg(res.appended);
        if (hidden_ > 0)
            text += QStringLiteral(" В таблице показаны первые %1 пакетов.").arg(shown_);
        status_->setText(text);
        setWindowTitle(QStringLiteral("Захват трафика — %1 (завершён)").arg(iface_));
    }
    if (closeAfterFinish_) close();
}

void CaptureWindow::closeEvent(QCloseEvent* event) {
    if (!finished_) {
        stopRequested_ = true;
        closeAfterFinish_ = true;
        stopBtn_->setEnabled(false);
        status_->setText(QStringLiteral("Остановка захвата…"));
        event->ignore();
        return;
    }
    QWidget::closeEvent(event);
}

void CaptureWindow::reject() {
    if (!finished_) {
        stopRequested_ = true;
        closeAfterFinish_ = true;
        stopBtn_->setEnabled(false);
        status_->setText(QStringLiteral("Остановка захвата…"));
        return;
    }
    close();
}
