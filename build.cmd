@echo off
rem Builds WinBox (x64 Release, plus the 32-bit sensor for WoW64 programs) with the Visual
rem Studio toolchain. Output: build\bin\
setlocal
for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath`) do set VSDIR=%%i
if not defined VSDIR (echo Visual Studio not found & exit /b 1)
rem ---- x86 sensor (separate environment)
cmd /c ""%VSDIR%\Common7\Tools\VsDevCmd.bat" -arch=x86 -host_arch=amd64 >nul && cmake -S "%~dp0." -B "%~dp0build32" -G Ninja -DCMAKE_BUILD_TYPE=Release >nul && cmake --build "%~dp0build32"" || exit /b 1
rem ---- x64 controller, sensor and tools
call "%VSDIR%\Common7\Tools\VsDevCmd.bat" -arch=amd64 -host_arch=amd64 >nul || exit /b 1
cmake -S "%~dp0." -B "%~dp0build" -G Ninja -DCMAKE_BUILD_TYPE=Release || exit /b 1
cmake --build "%~dp0build" || exit /b 1
for %%f in (winbox_hook32.dll behavior_sample32.exe evasion_tests32.exe) do copy /y "%~dp0build32\bin\%%f" "%~dp0build\bin\" >nul
echo.
echo Built: %~dp0build\bin\winbox.exe
