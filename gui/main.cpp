#include "LoginDialog.h"
#include "MainWindow.h"

#include <QApplication>

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("СОСВ-2026"));
    QApplication::setOrganizationName(QStringLiteral("НГТУ, кафедра ЗИ"));

    LoginDialog login;
    if (login.exec() != QDialog::Accepted) return 0;

    MainWindow window;
    window.show();
    return app.exec();
}
