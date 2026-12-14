@echo off
setlocal
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -File "%~dp0Invoke-LabDesktopIntegrityChecker.ps1" -Guided
set "ldicExit=%errorlevel%"
pause
exit /b %ldicExit%
