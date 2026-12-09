@echo off
setlocal
cd /d "%~dp0\.."
if not exist part1-calltrace\etwtrace\ct-etw.exe (
  echo Build the tracer first: open "x64 Native Tools Command Prompt for VS" and run part1-calltrace\etwtrace\build.bat
  exit /b 1
)
if not exist part1-calltrace\demo\demo_app.exe (
  echo Build the demo app first: run part1-calltrace\demo\build.bat
  exit /b 1
)
python -m pip install --quiet --disable-pip-version-check "pyinstaller>=6.3" || exit /b 1
python -m PyInstaller --noconfirm --clean --distpath dist --workpath build packaging\DiagnostIQ.spec || exit /b 1
echo.
echo Built dist\DiagnostIQ\DiagnostIQ.exe
echo Zipped dist\DiagnostIQ-windows.zip
