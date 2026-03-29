@echo off
:: This script will register the application in the context menu with absolute paths
echo Registering application in the context menu...

:: %~dp0 gets the absolute path of the folder where this .bat is executed
:: We assume the .bat is in the root of the project (next to Cargo.toml)
if exist "%~dp0encrypt_pro.exe" (
    set "EXE_PATH=%~dp0encrypt_pro.exe"
) else (
    set "EXE_PATH=%~dp0target\release\encrypt_pro.exe"
)

:: Check that the executable actually exists
if not exist "%EXE_PATH%" (
    echo Error: Executable not found at %EXE_PATH%
    echo Please make sure encrypt_pro.exe is in the same folder as this script.
    pause
    exit /b
)

:: Create keys for Encrypt (Closed padlock)
reg add "HKCR\*\shell\EncryptFileWithRust" /ve /d "Encrypt Pro" /f
reg add "HKCR\*\shell\EncryptFileWithRust" /v "Icon" /d "shell32.dll,47" /f
reg add "HKCR\*\shell\EncryptFileWithRust\command" /ve /d "\"%EXE_PATH%\" \"encrypt\" \"%%1\"" /f

:: Create keys for Decrypt (Open padlock)
reg add "HKCR\*\shell\DecryptFileWithRust" /ve /d "Decrypt Pro" /f
reg add "HKCR\*\shell\DecryptFileWithRust" /v "Icon" /d "imageres.dll,-116" /f
reg add "HKCR\*\shell\DecryptFileWithRust\command" /ve /d "\"%EXE_PATH%\" \"decrypt\" \"%%1\"" /f

echo.
echo Installation complete! You can now test the right-click menu.
pause