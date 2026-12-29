@echo off
setlocal
rem Executa a varredura pedindo elevacao (le BAM, Amcache, WindowsApps).
rem Sem admin a ferramenta continua funcionando, apenas com menos fontes.

if not exist "%~dp0umber-finch-scan.exe" (
  call "%~dp0compila.cmd"
  if errorlevel 1 exit /b 1
)

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "Start-Process -FilePath '%~dp0umber-finch-scan.exe' -ArgumentList '%*' -Verb RunAs -Wait"
