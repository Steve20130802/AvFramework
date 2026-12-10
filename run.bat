@echo off
rem ============================================================
rem  AV Framework one-click launcher (just double-click this file)
rem
rem  No arguments         : launch the GUI
rem  --selftest           : headless self-test
rem  --benchmark          : memory benchmark (optionally --size-mb 200)
rem  --autostart          : quiet start (tray + protection on)
rem  --install-shortcut   : create desktop / start-menu shortcuts
rem
rem  NOTE: keep comments ASCII-only. cmd.exe reads .bat files using the
rem  active OEM code page; non-ASCII text can corrupt the script.
rem  Real logic lives in run.ps1 (Chinese output is fine there, it is UTF-8 BOM).
rem ============================================================
setlocal EnableExtensions
set "SCRIPT_DIR=%~dp0"
set "PS1=%SCRIPT_DIR%run.ps1"

if not exist "%PS1%" (
    echo [ERROR] run.ps1 not found. Please make sure the folder is complete.
    pause
    exit /b 1
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%PS1%" %*
set "RC=%ERRORLEVEL%"

rem Keep the window open for console modes so output can be read.
if not "%~1"=="" (
    echo.
    pause
)
exit /b %RC%
