@echo off
REM ════════════════════════════════════════════════════════════════════════
REM   AmniGuard — Windows .exe build script
REM   Author : Abdullahi Mohamed Abdi  (TP073532)
REM
REM   Runs PyInstaller in --windowed mode so launching AmniGuard.exe never
REM   pops a console window. Bundles the assets/ folder so the logo/icon
REM   are still available when the exe is unpacked into %TEMP%\_MEIxxxx
REM   at runtime (asset_path() in Amni_Guard.py reads from sys._MEIPASS
REM   when the build is frozen).
REM ════════════════════════════════════════════════════════════════════════

setlocal
cd /d "%~dp0"

echo.
echo === AmniGuard build ===
echo Working directory: %CD%
echo.

REM ── Verify PyInstaller is available ────────────────────────────────────
REM   We invoke it via "python -m PyInstaller" so the script works even
REM   when pip put pyinstaller.exe outside PATH (common on per-user
REM   installs). The module-form invocation always resolves correctly.
python -c "import PyInstaller" >nul 2>&1
if errorlevel 1 (
    echo [error] PyInstaller is not installed in this Python env.
    echo         Install with:  pip install -r requirements.txt
    exit /b 1
)

REM ── Verify the icon exists; (re)generate logos if not ─────────────────
if not exist "assets\amniguard_icon.ico" (
    echo [info] Icon missing — generating brand assets first...
    python _make_logo.py
    if errorlevel 1 (
        echo [error] Logo generation failed. Aborting.
        exit /b 1
    )
)

REM ── Clean prior build artefacts (keeps the repo tidy) ─────────────────
if exist "build"           rmdir /s /q "build"
if exist "dist\AmniGuard"  rmdir /s /q "dist\AmniGuard"
if exist "AmniGuard.spec"  del /q "AmniGuard.spec"

REM ── Build ─────────────────────────────────────────────────────────────
REM   --onefile        single .exe (slower first launch, easiest to ship)
REM   --windowed       suppress the console window
REM   --name           output binary name → AmniGuard.exe
REM   --icon           Windows shell + alt-tab icon
REM   --add-data       copy assets/ into the bundle (sep is ";" on Win)
REM   --hidden-import  pull in modules PyInstaller misses by static scan
REM
REM Hidden imports cover matplotlib backends and PIL plug-ins that are
REM imported lazily at runtime — without them the exe builds clean but
REM the chart panel or PNG loader can fail at first use.
python -m PyInstaller ^
    --noconfirm ^
    --onefile ^
    --windowed ^
    --name "AmniGuard" ^
    --icon "assets\amniguard_icon.ico" ^
    --add-data "assets;assets" ^
    --hidden-import "PIL._tkinter_finder" ^
    --hidden-import "matplotlib.backends.backend_tkagg" ^
    --collect-submodules "watchdog" ^
    Amni_Guard.py

if errorlevel 1 (
    echo.
    echo [error] PyInstaller failed. See the log above.
    exit /b 1
)

echo.
echo === Build successful ===
echo Output: %CD%\dist\AmniGuard.exe
echo.
echo Quick smoke test:
echo     1. Double-click dist\AmniGuard.exe
echo     2. Sign in as  admin / admin123
echo     3. Add a watch folder, baseline it, start monitoring
echo.

endlocal
exit /b 0
