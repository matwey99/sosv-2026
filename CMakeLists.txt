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

add_executable(make_pcap tests/make_pcap.cpp)

add_executable(ids main.cpp ops.cpp ${CORE_SRC})
target_include_directories(ids PRIVATE ${CMAKE_SOURCE_DIR})
if(PCAP_LIBRARY)
    target_link_libraries(ids PRIVATE ${PCAP_LIBRARY})
    target_compile_definitions(ids PRIVATE HAVE_SENSOR=1)
endif()

find_package(Qt6 COMPONENTS Widgets QUIET)
if(Qt6_FOUND)
    set(GUI_COMMON_SRC
        gui/LoginDialog.cpp
        gui/MainWindow.cpp
        gui/CaptureWindow.cpp
        gui/EventDialog.cpp
        gui/EventModel.cpp
        gui/RulesDialog.cpp)
    set(GUI_SRC gui/main.cpp ${GUI_COMMON_SRC})
    if(APPLE)
        option(BUILD_MACOS_BUNDLE "Build macOS .app bundle" OFF)
    endif()
    if(APPLE AND BUILD_MACOS_BUNDLE)
        add_executable(ids_gui MACOSX_BUNDLE
            ${GUI_SRC}
            resources.qrc
            assets/icon.icns
            ${CORE_SRC})
        set_source_files_properties(assets/icon.icns PROPERTIES
            MACOSX_PACKAGE_LOCATION "Resources")
        set_target_properties(ids_gui PROPERTIES
            OUTPUT_NAME "SOSV-2026"
            MACOSX_BUNDLE_BUNDLE_NAME "СОСВ-2026"
            MACOSX_BUNDLE_GUI_IDENTIFIER "ru.nstu.sosv2026"
            MACOSX_BUNDLE_BUNDLE_VERSION "1.0"
            MACOSX_BUNDLE_SHORT_VERSION_STRING "1.0"
            MACOSX_BUNDLE_ICON_FILE "icon.icns"
            MACOSX_BUNDLE_COPYRIGHT "Учебный проект НГТУ, 2026")
    else()
        add_executable(ids_gui
            ${GUI_SRC}
            resources.qrc
            ${CORE_SRC})
    endif()
    target_include_directories(ids_gui PRIVATE ${CMAKE_SOURCE_DIR})
    target_link_libraries(ids_gui PRIVATE Qt6::Widgets)
    if(PCAP_LIBRARY)
        target_link_libraries(ids_gui PRIVATE ${PCAP_LIBRARY})
        target_compile_definitions(ids_gui PRIVATE HAVE_SENSOR=1)
    endif()

    add_executable(gui_smoke
        tests/gui_smoke.cpp
        ${GUI_COMMON_SRC}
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
