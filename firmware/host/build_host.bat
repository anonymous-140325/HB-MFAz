@echo off
rem Builds the board application for the PC (no hardware): same fh_device.hpp / fh_app.hpp, SRAM replaced by a recorded read.
rem Usage:   firmware\host\build_host.bat board1        (needs boards\board1\puf_data.h from enrollment\provision.py and a MinGW-w64 g++ on PATH)
rem Output:  build\board1\host.exe
setlocal
cd /d "%~dp0"
set BOARD=%1
if "%BOARD%"=="" (echo usage: build_host.bat ^<board name^> & exit /b 1)
if not exist "..\..\boards\%BOARD%\puf_data.h" (echo no boards\%BOARD%\puf_data.h - run enrollment\provision.py first & exit /b 1)
if not exist "..\..\boards\%BOARD%\psk.h" (echo no boards\%BOARD%\psk.h - run enrollment\provision.py first & exit /b 1)
set OUT=..\..\build\%BOARD%
if not exist "%OUT%" mkdir "%OUT%"
g++ -std=gnu++17 -O2 -Wall -Wextra -static -DFH_NBLK=5 -I..\src -I..\..\boards\%BOARD% -I..\..\lib host_main.cpp -o %OUT%\host.exe || exit /b 1
echo Built build\%BOARD%\host.exe
