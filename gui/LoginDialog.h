#pragma once
#include <QDialog>

class QLineEdit;
class QLabel;
class QPushButton;

class LoginDialog : public QDialog {
    Q_OBJECT
public:
    explicit LoginDialog(QWidget* parent = nullptr);

private slots:
    void submit();

private:
    bool setupMode_;
    int attemptsLeft_ = 3;
    QLineEdit* login_;
    QLineEdit* password_;
    QLineEdit* repeat_;
    QLabel* error_;
    QPushButton* ok_;
};
