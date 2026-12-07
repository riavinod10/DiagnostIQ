@echo off
setlocal
cd /d "%~dp0"
where clang >nul 2>nul || (echo clang not found. Add D:\LLVM\bin to PATH or open the VS dev shell. & exit /b 1)
clang -O0 -g -gcodeview -c ..\lib\calltrace.c -I..\lib -o calltrace.obj || goto :fail
clang -O1 -g -gcodeview -finstrument-functions -c demo_app.c -I..\lib -o demo_app.obj || goto :fail
clang -g -fuse-ld=lld -Wl,/DEBUG demo_app.obj calltrace.obj -o demo_app.exe || goto :fail
del /q *.obj 2>nul
echo Built demo_app.exe
exit /b 0
:fail
echo BUILD FAILED
exit /b 1
