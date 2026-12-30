@echo off
rem Xgo Decepticon Defence Bot v1000.0 - Windows launcher
rem By Joel Garland / Xgo Australia. Defensive software for your own website.
cd /d "%~dp0"
title Xgo Defence Bot
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js 22.6 or newer is needed. Install it from https://nodejs.org then run this again.
  pause
  exit /b 1
)
for /f "tokens=1 delims=." %%v in ('node -p "process.versions.node"') do set NODEMAJOR=%%v
if %NODEMAJOR% LSS 22 (
  echo Your Node.js is too old. Install Node.js 22.6 or newer from https://nodejs.org
  pause
  exit /b 1
)
:menu
echo.
echo  Xgo Decepticon Defence Bot v1000.0
echo  ----------------------------------
echo  1  Start protection (needs config.json)
echo  2  First-time setup (creates config.json)
echo  3  Health check (doctor - no secret values shown)
echo  4  Run tests
echo  5  Simulated attack test (safe, this computer only)
echo  6  Exit
set /p CHOICE=Choose 1-6:
if "%CHOICE%"=="1" node --experimental-strip-types defence-bot.ts
if "%CHOICE%"=="2" node --experimental-strip-types defence-bot.ts --init
if "%CHOICE%"=="3" node --experimental-strip-types defence-bot.ts --doctor
if "%CHOICE%"=="4" node --experimental-strip-types test.js
if "%CHOICE%"=="5" node --experimental-strip-types defence-bot.ts --simulate-attacks
if "%CHOICE%"=="6" exit /b 0
goto menu
