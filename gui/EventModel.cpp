#include "EventModel.h"

#include <QColor>

EventModel::EventModel(QObject* parent) : QAbstractTableModel(parent) {}

int EventModel::rowCount(const QModelIndex& parent) const {
    return parent.isValid() ? 0 : (int)events_.size();
}

int EventModel::columnCount(const QModelIndex& parent) const {
    return parent.isValid() ? 0 : 7;
}

QVariant EventModel::data(const QModelIndex& index, int role) const {
    if (!index.isValid() || index.row() >= (int)events_.size()) return {};
    const SecurityEvent& ev = events_[index.row()];
    const int col = index.column();

    if (role == Qt::DisplayRole) {
        switch (col) {
            case 0: return ev.id;
            case 1: return QString::fromStdString(dateTimeToString(ev.dateTime));
            case 2: return QString::fromUtf8(ev.srcIp);
            case 3: return QString::fromUtf8(THREAT_NAMES[ev.threatType]);
            case 4: return ev.severity;
            case 5: return QString::fromUtf8(STATUS_NAMES[ev.status]);
            case 6: return QString::fromUtf8(ev.description);
        }
    }

    if (role == Qt::UserRole) {
        switch (col) {
            case 0: return ev.id;
            case 1: return (qulonglong)ev.dateTime;
            case 2: return QString::fromUtf8(ev.srcIp);
            case 3: return ev.threatType;
            case 4: return ev.severity;
            case 5: return ev.status;
            case 6: return QString::fromUtf8(ev.description);
        }
    }
    if (role == Qt::TextAlignmentRole && (col == 0 || col == 4))
        return (int)(Qt::AlignCenter);
    if (role == Qt::ForegroundRole && col == 5) {
        switch (ev.status) {
            case 1: return QColor(176, 120, 0);
            case 2: return QColor(190, 40, 40);
            default: return QColor(120, 120, 120);
        }
    }
    return {};
}

QVariant EventModel::headerData(int section, Qt::Orientation orientation, int role) const {
    if (role != Qt::DisplayRole || orientation != Qt::Horizontal) return {};
    switch (section) {
        case 0: return QStringLiteral("№");
        case 1: return QStringLiteral("Дата и время");
        case 2: return QStringLiteral("IP-адрес");
        case 3: return QStringLiteral("Тип угрозы");
        case 4: return QStringLiteral("Крит.");
        case 5: return QStringLiteral("Статус");
        case 6: return QStringLiteral("Описание");
    }
    return {};
}

void EventModel::setEvents(const std::vector<SecurityEvent>& events) {
    beginResetModel();
    events_ = events;
    endResetModel();
}
