#pragma once
#include "../core.h"
#include "CaptureWindow.h"

#include <QMainWindow>
#include <QPointer>

class EventModel;
class QSortFilterProxyModel;
class QTableView;
class QLineEdit;
class QAction;
class QCloseEvent;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget* parent = nullptr);

private slots:
    void createJournal();
    void addEvent();
    void editEvent();
    void deleteEvent();
    void searchByIp();
    void openFilter();
    void resetView();
    void respond();
    void toggleCritical(bool on);
    void reload();
    void importPcapDialog();
    void importPcapFile(const QString& path);
    void captureLiveDialog();
    void captureFromInterface(const QString& iface, int seconds);

private:
    bool selectedId(int& id);
    void updateStatus();
    void updateActions();
    QString filterDescription() const;

    EventModel* model_;
    QSortFilterProxyModel* proxy_;
    QTableView* table_;
    QLineEdit* search_;

    QAction* actCreate_;
    QAction* actAdd_;
    QAction* actEdit_;
    QAction* actDelete_;
    QAction* actRespond_;
    QAction* actCritical_;
    QAction* actFilter_;
    QAction* actReset_;
    QAction* actImport_;
    QAction* actCapture_;
    QPointer<CaptureWindow> captureWin_;

    bool viewCritical_ = false;
    bool filterActive_ = false;
    bool fileOk_ = false;
    core::FilterSpec filterSpec_;

protected:
    void closeEvent(QCloseEvent* event) override;
};
