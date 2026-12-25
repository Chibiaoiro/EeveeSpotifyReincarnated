@echo off
setlocal EnableExtensions

rem Merged into Tools/ChromaPlusPatcher (combined patcher, --livecontainer-only
rem mode). This .bat is kept so the old drag-and-drop workflow keeps working.

if "%~1"=="" (
    echo Drag and drop a Chroma + Eevee Spotify .ipa onto this file.
    echo It writes a new ^<name^>-livecontainer.ipa next to the input IPA.
    echo.
    pause
    exit /b 1
)

set "FAIL="
:loop
if "%~1"=="" goto done
if exist "%~dp0..\ChromaPlusPatcher\ChromaPlusPatcher.exe" (
    "%~dp0..\ChromaPlusPatcher\ChromaPlusPatcher.exe" --livecontainer-only "%~1"
) else (
    py -c "import capstone" 2>nul || py -m pip install capstone
    py "%~dp0..\ChromaPlusPatcher\patch_chroma_plus.py" --livecontainer-only "%~1"
)
if errorlevel 1 set "FAIL=1"
shift
goto loop

:done
echo.
if defined FAIL (
    echo Patch FAILED. Read the error above. Do not install the input IPA unpatched.
    pause
    exit /b 1
)
echo Finished. Import the new *-livecontainer.ipa in LiveContainer after deleting the old app.
pause
exit /b 0
