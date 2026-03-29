@echo off
:: This script removes the application options from the Windows context menu
echo Removing the application from the context menu...

:: Delete the entire tree of the Encrypt option (/f forces deletion without prompting)
reg delete "HKCR\*\shell\EncryptFileWithRust" /f

:: Delete the entire tree of the Decrypt option
reg delete "HKCR\*\shell\DecryptFileWithRust" /f

echo.
echo Uninstallation complete! The options will no longer appear on right-click.
pause