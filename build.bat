@echo off

setlocal
cd /d "%~dp0"

set "NAME=amcache-evilhunter"
set "SCRIPT=%~dp0amcache-evilhunter.py"
set "ICON=%~dp0images\icon.ico"
set "REQ=requirements.txt"
set "VENV=build\venv"
set "PYVER=3.12"
set "PYDIR=Python%PYVER:.=%"

if not exist "%REQ%" goto :norepo
if not exist "%SCRIPT%" goto :norepo

call :find_python
if defined PYEXE goto :have_python

echo [*] Python %PYVER% not found, installing it with winget...
winget install -e --id Python.Python.%PYVER% --accept-package-agreements --accept-source-agreements
call :find_python
if defined PYEXE goto :have_python

echo Error: Python %PYVER% is not available.
echo Install it from https://www.python.org/downloads/ and run this script again.
exit /b 1

:have_python
echo [*] Using %PYEXE%
echo [*] Creating the build environment...
"%PYEXE%" -m venv "%VENV%" || goto :fail
set "VPY=%VENV%\Scripts\python.exe"
"%VPY%" -m pip install --upgrade pip || goto :fail
"%VPY%" -m pip install -r "%REQ%" pyinstaller || goto :fail

set "ICONOPT="
if exist "%ICON%" set ICONOPT=--icon "%ICON%"

echo [*] Building %NAME%.exe...
"%VPY%" -m PyInstaller --clean --noconfirm --onefile --console ^
  --name "%NAME%" %ICONOPT% ^
  --distpath dist --workpath build\work --specpath build ^
  --hidden-import=Registry ^
  --collect-all=requests ^
  --collect-all=rich ^
  "%SCRIPT%" || goto :fail

echo.
echo [*] Build complete: dist\%NAME%.exe
exit /b 0

:find_python
set "PYEXE="
for /f "delims=" %%P in ('py -%PYVER% -c "import sys; print(sys.executable)" 2^>nul') do set "PYEXE=%%P"
if defined PYEXE exit /b 0
if exist "%LOCALAPPDATA%\Programs\Python\%PYDIR%\python.exe" set "PYEXE=%LOCALAPPDATA%\Programs\Python\%PYDIR%\python.exe"
if defined PYEXE exit /b 0
if exist "%ProgramFiles%\%PYDIR%\python.exe" set "PYEXE=%ProgramFiles%\%PYDIR%\python.exe"
exit /b 0

:norepo
echo Error: run this script from the repository (missing %REQ% or %NAME%.py).
exit /b 1

:fail
echo.
echo Error: build failed.
exit /b 1
