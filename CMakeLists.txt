cmake_minimum_required(VERSION 3.16)
project(sosv2026 LANGUAGES CXX)

set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()
add_compile_options(-Wall -Wextra)

if(APPLE AND EXISTS "/opt/homebrew/opt/qt")
    list(APPEND CMAKE_PREFIX_PATH "/opt/homebrew/opt/qt")
endif()

set(CORE_SRC auth.cpp core.cpp fileio.cpp record.cpp sensor.cpp util.cpp)
find_library(PCAP_LIBRARY pcap)

add_executable(ids main.cpp ops.cpp ${CORE_SRC})
target_include_directories(ids PRIVATE ${CMAKE_SOURCE_DIR})
if(PCAP_LIBRARY)
    target_link_libraries(ids PRIVATE ${PCAP_LIBRARY})
    target_compile_definitions(ids PRIVATE HAVE_SENSOR=1)
endif()

find_package(Qt6 COMPONENTS Widgets QUIET)
if(Qt6_FOUND)
    add_executable(ids_gui
        gui/main.cpp
        gui/LoginDialog.cpp
        gui/MainWindow.cpp
        gui/CaptureWindow.cpp
        gui/EventDialog.cpp
        gui/EventModel.cpp
        gui/RulesDialog.cpp
        resources.qrc
        ${CORE_SRC})
    target_include_directories(ids_gui PRIVATE ${CMAKE_SOURCE_DIR})
    target_link_libraries(ids_gui PRIVATE Qt6::Widgets)
    if(PCAP_LIBRARY)
        target_link_libraries(ids_gui PRIVATE ${PCAP_LIBRARY})
        target_compile_definitions(ids_gui PRIVATE HAVE_SENSOR=1)
    endif()

    add_executable(gui_smoke
        tests/gui_smoke.cpp
        gui/LoginDialog.cpp
        gui/MainWindow.cpp
        gui/CaptureWindow.cpp
        gui/EventDialog.cpp
        gui/EventModel.cpp
        gui/RulesDialog.cpp
        resources.qrc
        ${CORE_SRC})
    target_include_directories(gui_smoke PRIVATE ${CMAKE_SOURCE_DIR})
    target_link_libraries(gui_smoke PRIVATE Qt6::Widgets)
    if(PCAP_LIBRARY)
        target_link_libraries(gui_smoke PRIVATE ${PCAP_LIBRARY})
        target_compile_definitions(gui_smoke PRIVATE HAVE_SENSOR=1)
    else()
        message(STATUS "libpcap не найдена: сенсор трафика будет недоступен")
    endif()
else()
    message(STATUS "Qt6 не найден: графическая версия не собирается, консольная доступна")
endif()
