#include "LoginDialog.h"
#include "MainWindow.h"

#include <QApplication>
#include <QIcon>

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("СОСВ-2026"));
    QApplication::setOrganizationName(QStringLiteral("НГТУ, кафедра ЗИ"));
    QApplication::setApplicationVersion(QStringLiteral("1.0"));
    QApplication::setWindowIcon(QIcon(QStringLiteral(":/icon.png")));

    LoginDialog login;
    if (login.exec() != QDialog::Accepted) return 0;

    MainWindow window;
    window.show();
    return app.exec();
}
