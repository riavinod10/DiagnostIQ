@echo off
clang -O0 -g -gcodeview -c trace.c -o trace.obj || goto :fail
clang -O0 -g -gcodeview -finstrument-functions -c hello.c -o hello.obj || goto :fail
clang -g -fuse-ld=lld -Wl,/DEBUG hello.obj trace.obj -o hello.exe || goto :fail
hello.exe
goto :eof
:fail
echo BUILD FAILED
