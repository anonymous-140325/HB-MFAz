@echo off
rem Builds the FH-MFAz board firmware for one enrolled board.
rem Usage:   firmware\build.bat board1        (needs boards\board1\puf_data.h and psk.h from enrollment\provision.py)
rem Output:  build\board1\fw.elf and fw.bin
rem Compiler: arm-none-eabi-gcc (tested: GNU Tools for STM32 14.3.rel1). Put it on PATH, or set ARM_GCC_BIN to its "bin" folder.
rem Layout: 5 blocks of BCH(255,47) = 1275 PUF cells, 160 bytes of helper data. The build fails if puf_data.h does not match.
setlocal
cd /d "%~dp0"
set BOARD=%1
if "%BOARD%"=="" (echo usage: build.bat ^<board name^> & exit /b 1)
if not exist "..\boards\%BOARD%\puf_data.h" (echo no boards\%BOARD%\puf_data.h - run enrollment\provision.py first & exit /b 1)
if not exist "..\boards\%BOARD%\psk.h" (echo no boards\%BOARD%\psk.h - run enrollment\provision.py first & exit /b 1)
if defined ARM_GCC_BIN set "PATH=%ARM_GCC_BIN%;%PATH%"
where arm-none-eabi-gcc >nul 2>nul || (echo arm-none-eabi-gcc not found: put it on PATH or set ARM_GCC_BIN & exit /b 1)
set OUT=..\build\%BOARD%
if not exist "%OUT%" mkdir "%OUT%"
set ST=..\third_party\st
set INC=-Isrc -I..\boards\%BOARD% -I..\lib -I%ST%\cmsis\device -I%ST%\cmsis\include
set CF=-mcpu=cortex-m3 -mthumb -Os -Wall -Wextra -ffunction-sections -fdata-sections -DSTM32L152xE -DFH_NBLK=5
arm-none-eabi-gcc %CF% -std=gnu11 %INC% -c %ST%\system\system_stm32l1xx.c -o %OUT%\system.o || exit /b 1
arm-none-eabi-gcc -mcpu=cortex-m3 -mthumb -x assembler-with-cpp -c %ST%\startup\startup_stm32l152retx.s -o %OUT%\startup.o || exit /b 1
arm-none-eabi-g++ %CF% -std=gnu++17 -fno-exceptions -fno-rtti -fno-threadsafe-statics %INC% -c src\main.cpp -o %OUT%\main.o || exit /b 1
arm-none-eabi-g++ -mcpu=cortex-m3 -mthumb -T%ST%\linker\STM32L152RETX_FLASH.ld check.ld --specs=nano.specs --specs=nosys.specs -Wl,--gc-sections -Wl,-Map=%OUT%\fw.map %OUT%\startup.o %OUT%\system.o %OUT%\main.o -o %OUT%\fw.elf -Wl,--start-group -lc -lm -Wl,--end-group || exit /b 1
arm-none-eabi-objcopy -O binary %OUT%\fw.elf %OUT%\fw.bin || exit /b 1
arm-none-eabi-size %OUT%\fw.elf
arm-none-eabi-nm %OUT%\fw.elf | findstr /i " _ebss _sbss g_wcap"
echo.
echo Built build\%BOARD%\fw.bin   (static RAM must end below 0x20001C00; the link fails otherwise)
