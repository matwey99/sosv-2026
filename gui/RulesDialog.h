#pragma once
#include <QDialog>

class QLineEdit;
class QSpinBox;

class RulesDialog : public QDialog {
    Q_OBJECT
public:
    explicit RulesDialog(QWidget* parent = nullptr);

private slots:
    void saveAndAccept();

private:
    QSpinBox* portScanPorts_;
    QSpinBox* portScanWindow_;
    QLineEdit* brutePorts_;
    QSpinBox* bruteAttempts_;
    QSpinBox* bruteWindow_;
    QSpinBox* synFloodPackets_;
    QSpinBox* synFloodWindow_;
    QSpinBox* icmpFloodPackets_;
    QSpinBox* icmpFloodWindow_;
    QLineEdit* c2Ports_;
    QLineEdit* c2Domains_;
    QSpinBox* dnsTunnelNames_;
    QSpinBox* dnsTunnelWindow_;
};
