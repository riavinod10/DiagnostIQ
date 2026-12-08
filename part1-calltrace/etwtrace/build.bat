@echo off
setlocal
cd /d "%~dp0"
cl /nologo /O2 /W3 /DUNICODE /D_UNICODE ct_etw.c /link tdh.lib advapi32.lib /OUT:ct-etw.exe
if errorlevel 1 exit /b 1
del /q ct_etw.obj 2>nul
echo built %~dp0ct-etw.exe
