#pragma once
#include "../record.h"

#include <QDialog>

class QDateTimeEdit;
class QLineEdit;
class QComboBox;
class QSpinBox;
class QLabel;

class EventDialog : public QDialog {
    Q_OBJECT
public:
    explicit EventDialog(int id, QWidget* parent = nullptr);
    explicit EventDialog(const SecurityEvent& ev, QWidget* parent = nullptr);

    SecurityEvent value() const { return event_; }

private slots:
    void tryAccept();

private:
    void build();
    void fill(const SecurityEvent& ev);

    SecurityEvent event_{};
    QDateTimeEdit* dt_;
    QLineEdit* ip_;
    QComboBox* type_;
    QSpinBox* sev_;
    QComboBox* status_;
    QLineEdit* desc_;
    QLabel* error_;
};
