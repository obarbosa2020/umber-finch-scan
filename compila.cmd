@echo off
setlocal
rem Compila o UmberFinchScan com o compilador C# que ja existe no Windows.

set "SRC=%~dp0Fonte\UmberFinchScan.cs"
set "OUT=%~dp0umber-finch-scan.exe"

set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if not exist "%CSC%" (
  echo [ERRO] Compilador C# do .NET Framework nao encontrado.
  echo        Esperado em %WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
  exit /b 1
)

if not exist "%SRC%" (
  echo [ERRO] Fonte nao encontrada: %SRC%
  exit /b 1
)

echo Compilando com "%CSC%" ...
"%CSC%" /nologo /codepage:65001 /optimize+ /platform:anycpu /target:exe ^
  /out:"%OUT%" "%SRC%"

if errorlevel 1 (
  echo [ERRO] Falha na compilacao.
  exit /b 1
)

echo OK: "%OUT%"
exit /b 0
