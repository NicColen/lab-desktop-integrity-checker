@echo off
setlocal
rem Keep inherited PowerShell 7 modules out of this Windows PowerShell session.
set "PSModulePath=%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules"
echo Lab Desktop Integrity Checker - authorized spare desktop pilot
echo Requesting a temporary PowerShell policy for this run only. No settings are saved.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0app\Start-Pilot.ps1"
set "result=%errorlevel%"
if "%result%"=="1" echo Pilot stopped. If scripts are blocked, ask IT for an approved way to run the kit.
pause
exit /b %result%
