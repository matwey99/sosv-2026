#include "LoginDialog.h"
#include "MainWindow.h"

#include <QApplication>
#include <QDir>
#include <QIcon>
#include <QStandardPaths>

static void prepareWorkingDirectory() {
    bool portable = false;
#ifdef Q_OS_MACOS
    portable = QCoreApplication::applicationDirPath().contains(QStringLiteral(".app/Contents/MacOS"));
#elif defined(Q_OS_LINUX)
    portable = qEnvironmentVariableIsSet("APPIMAGE") ||
               QCoreApplication::applicationDirPath().endsWith(QStringLiteral("/usr/bin"));
#endif
    if (!portable) return;
    QString dir = QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation);
    if (dir.isEmpty()) dir = QDir::homePath();
    dir += QStringLiteral("/SOSV-2026");
    QDir().mkpath(dir);
    QDir::setCurrent(dir);
}

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("СОСВ-2026"));
    QApplication::setOrganizationName(QStringLiteral("НГТУ, кафедра ЗИ"));
    QApplication::setApplicationVersion(QStringLiteral("1.0"));
    QApplication::setWindowIcon(QIcon(QStringLiteral(":/icon.png")));
    prepareWorkingDirectory();

    LoginDialog login;
    if (login.exec() != QDialog::Accepted) return 0;

    MainWindow window;
    window.show();
    return app.exec();
}
