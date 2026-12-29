@echo off
setlocal
rem Launcher: compila se necessario e executa a varredura (sem elevacao).
rem Uso: escanear.cmd [opcoes]   ->   ver /help

if not exist "%~dp0umber-finch-scan.exe" (
  call "%~dp0compila.cmd"
  if errorlevel 1 exit /b 1
)

"%~dp0umber-finch-scan.exe" %*
exit /b %errorlevel%
