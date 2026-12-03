@echo off
rem ADLens - build.cmd
rem Builds ADLens.exe with the C# compiler that ships with .NET Framework 4.x.
rem No Visual Studio, SDK, NuGet or third-party tools needed. No admin rights needed.
rem The self-tests are compiled and run in a temporary folder and then deleted:
rem bin\ holds only ADLens.exe and ADLens.exe.config.
setlocal
cd /d "%~dp0"

set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
if not exist "%CSC%" (
  echo ERROR: csc.exe from .NET Framework 4.x was not found.
  exit /b 1
)

if not exist bin mkdir bin
set REFS=/r:System.dll /r:System.Core.dll /r:System.Xml.dll /r:System.Xml.Linq.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.DirectoryServices.Protocols.dll /r:System.Web.Extensions.dll
set SRC=/recurse:src\*.cs Properties\AssemblyInfo.cs
set COMMON=/nologo /target:winexe /optimize+ /platform:anycpu /utf8output /win32manifest:app.manifest %REFS%

if not exist res\app.ico (
  echo [1/3] Drawing the application icon...
  "%CSC%" %COMMON% /out:bin\_icon.exe %SRC% || exit /b 1
  bin\_icon.exe /makeicon:res\app.ico
  del bin\_icon.exe
)

echo [2/3] Compiling ADLens.exe...
"%CSC%" %COMMON% /win32icon:res\app.ico /out:bin\ADLens.exe %SRC% || exit /b 1
if exist ADLens.exe.config copy /y ADLens.exe.config bin\ >nul

echo [3/3] Running the self-tests...
set T=%TEMP%\ADLens-tests-%RANDOM%
mkdir "%T%"
"%CSC%" /nologo /target:exe /out:"%T%\ADLens-tests.exe" %REFS% /recurse:src\Core\*.cs src\Branding.cs tests\Tests.cs || (rmdir /s /q "%T%" & exit /b 1)
"%T%\ADLens-tests.exe" > "%T%\result.txt"
set RC=%ERRORLEVEL%
if not "%RC%"=="0" (
  type "%T%\result.txt"
  echo TESTS FAILED: %RC%
  rmdir /s /q "%T%"
  exit /b 1
)
findstr /c:"passed," "%T%\result.txt"
rmdir /s /q "%T%"

echo.
echo Built: %CD%\bin\ADLens.exe
echo Open the window: double-click it.  Commands: start /wait bin\ADLens.exe help
endlocal
