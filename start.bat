@echo off
title fuck_baidunetdisk
cd /d "%~dp0"
echo ============================================================
echo   fuck_baidunetdisk launcher
echo ------------------------------------------------------------
echo   BaiduNetdisk client NOT found on this machine.
echo   At the menu choose:
echo     1 = enter full path of BaiduNetdisk.exe
echo     2 = configure proxy and cert only, start client yourself
echo     q = quit without changing anything
echo ============================================================
echo.
fuck_baidunetdisk.exe -seconds 300
echo.
echo [exited] restore:   fuck_baidunetdisk.exe -restore
echo [cleanup] uninstall: fuck_baidunetdisk.exe -uninstall
echo.
pause
