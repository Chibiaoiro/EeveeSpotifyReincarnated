@echo off
setlocal
title Chroma Plus Patcher
if "%~1"=="" (
  echo Drag a Chroma 1.3.0 IPA onto this file, then a "-unlocked" IPA
  echo will be created next to it.
  echo.
  pause
  exit /b 1
)
set "SCRIPT=%~dp0patch_chroma_plus.py"
py -c "import capstone" 2>nul || py -m pip install capstone
py "%SCRIPT%" "%~1"
echo.
pause
