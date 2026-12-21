#pragma once
#include "../record.h"

#include <QAbstractTableModel>
#include <vector>

class EventModel : public QAbstractTableModel {
    Q_OBJECT
public:
    explicit EventModel(QObject* parent = nullptr);

    int rowCount(const QModelIndex& parent = QModelIndex()) const override;
    int columnCount(const QModelIndex& parent = QModelIndex()) const override;
    QVariant data(const QModelIndex& index, int role) const override;
    QVariant headerData(int section, Qt::Orientation orientation,
                        int role) const override;

    void setEvents(const std::vector<SecurityEvent>& events);
    const std::vector<SecurityEvent>& events() const { return events_; }
    SecurityEvent eventAt(int row) const { return events_.at(row); }

private:
    std::vector<SecurityEvent> events_;
};
