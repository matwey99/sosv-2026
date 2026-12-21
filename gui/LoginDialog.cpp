#include "LoginDialog.h"
#include "../auth.h"

#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QVBoxLayout>

LoginDialog::LoginDialog(QWidget* parent) : QDialog(parent) {
    setupMode_ = !authFileExists();
    setWindowTitle(setupMode_ ? QStringLiteral("СОСВ-2026 — первичная настройка")
                              : QStringLiteral("СОСВ-2026 — вход"));
    setFixedWidth(400);

    auto* title = new QLabel(QStringLiteral("СОСВ-2026"));
    QFont titleFont = title->font();
    titleFont.setPointSize(18);
    titleFont.setBold(true);
    title->setFont(titleFont);
    title->setAlignment(Qt::AlignCenter);

    auto* subtitle = new QLabel(QStringLiteral(
        "Система обнаружения сетевых вторжений\n"
        "и автоматизированного реагирования на угрозы"));
    subtitle->setAlignment(Qt::AlignCenter);
    subtitle->setStyleSheet(QStringLiteral("color: gray;"));

    login_ = new QLineEdit;
    login_->setMaxLength(32);
    password_ = new QLineEdit;
    password_->setMaxLength(64);
    password_->setEchoMode(QLineEdit::Password);
    repeat_ = new QLineEdit;
    repeat_->setMaxLength(64);
    repeat_->setEchoMode(QLineEdit::Password);

    auto* form = new QFormLayout;
    form->addRow(QStringLiteral("Логин:"), login_);
    form->addRow(QStringLiteral("Пароль:"), password_);
    if (setupMode_) form->addRow(QStringLiteral("Повторите пароль:"), repeat_);

    error_ = new QLabel;
    error_->setStyleSheet(QStringLiteral("color: #b02828;"));
    error_->setWordWrap(true);
    error_->hide();

    ok_ = new QPushButton(setupMode_ ? QStringLiteral("Создать учётную запись")
                                     : QStringLiteral("Войти"));
    ok_->setDefault(true);
    auto* cancel = new QPushButton(QStringLiteral("Выход"));
    auto* buttons = new QHBoxLayout;
    buttons->addStretch();
    buttons->addWidget(ok_);
    buttons->addWidget(cancel);

    auto* root = new QVBoxLayout(this);
    root->addWidget(title);
    root->addWidget(subtitle);
    root->addSpacing(8);
    root->addLayout(form);
    root->addWidget(error_);
    root->addLayout(buttons);

    connect(ok_, &QPushButton::clicked, this, &LoginDialog::submit);
    connect(cancel, &QPushButton::clicked, this, &QDialog::reject);
}

void LoginDialog::submit() {
    const std::string login = login_->text().trimmed().toStdString();
    const std::string pass = password_->text().toStdString();

    auto showError = [this](const QString& text) {
        error_->setText(text);
        error_->show();
    };

    if (login.empty() || pass.empty() ||
        login.find_first_of(" \t") != std::string::npos ||
        pass.find_first_of(" \t") != std::string::npos) {
        showError(QStringLiteral("Ошибка: значение не может быть пустым или содержать пробелы."));
        return;
    }

    if (setupMode_) {
        if (pass != repeat_->text().toStdString()) {
            showError(QStringLiteral("Ошибка: пароли не совпадают, попробуйте ещё раз."));
            return;
        }
        try {
            createAccount(login, pass);
        } catch (const std::exception& e) {
            showError(QStringLiteral("Ошибка операции: ") + QString::fromUtf8(e.what()));
            return;
        }
        accept();
        return;
    }

    if (checkCredentials(login, pass)) {
        accept();
        return;
    }
    --attemptsLeft_;
    if (attemptsLeft_ <= 0) {
        QMessageBox::warning(this, QStringLiteral("СОСВ-2026"),
                             QStringLiteral("Доступ к записям закрыт."));
        reject();
        return;
    }
    showError(QStringLiteral("Неверные учётные данные. Осталось попыток: %1.")
                  .arg(attemptsLeft_));
    password_->clear();
    password_->setFocus();
}
