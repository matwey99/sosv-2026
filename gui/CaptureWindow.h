#pragma once
#include "../sensor.h"

#include <QDialog>
#include <QString>

class QLabel;
class QPushButton;
class QTableWidget;

class CaptureWindow : public QDialog {
    Q_OBJECT
public:
    explicit CaptureWindow(const QString& iface, int seconds, QWidget* parent = nullptr);

    void addPacket(const sensor::PacketRecord& rec);
    void finishCapture(const sensor::Summary& res, const QString& error);

    bool stopRequested() const { return stopRequested_; }
    bool isFinished() const { return finished_; }

protected:
    void closeEvent(QCloseEvent* event) override;
    void reject() override;

private:
    QString iface_;
    QTableWidget* table_;
    QLabel* status_;
    QPushButton* stopBtn_;
    QPushButton* closeBtn_;
    long packets_ = 0;
    long shown_ = 0;
    long hidden_ = 0;
    bool stopRequested_ = false;
    bool finished_ = false;
    bool closeAfterFinish_ = false;
};
