@echo off
setlocal
cd /d "%~dp0"
set DETOURS=..\..\third_party\Detours
if not exist "%DETOURS%\lib.X64\detours.lib" (
  echo Detours is not built. Run nmake in third_party\Detours\src first.
  exit /b 1
)
where cl >nul 2>nul || (
  echo cl.exe not found. Open the VS developer shell first.
  exit /b 1
)
cl /nologo /O2 /MT /W3 /LD /I"%DETOURS%\include" apihook.c /link /LIBPATH:"%DETOURS%\lib.X64" user32.lib /OUT:apihook.dll || goto :fail
cl /nologo /O2 /MT /W3 attach.c /link user32.lib /OUT:ct-attach.exe || goto :fail
del /q *.obj *.exp *.lib 2>nul
echo Built apihook.dll and ct-attach.exe
exit /b 0
:fail
echo BUILD FAILED
exit /b 1
