@echo off
rem Build CrashViewer with MinGW-w64 (g++ and windres on PATH)
windres res\app.rc -O coff -o app.res.o || exit /b 1
g++ -std=c++17 -O2 -DNDEBUG -municode -mwindows -static -s -o CrashViewer.exe src\main.cpp app.res.o -lwevtapi -lwintrust -lcrypt32 -lcomdlg32 -lshell32 -lgdi32 -luser32 -ladvapi32 -ldwmapi -ld2d1 -ldwrite -lwindowscodecs -lsecur32 -lole32 -luuid || exit /b 1
del app.res.o
echo Built CrashViewer.exe
