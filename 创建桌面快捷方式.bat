@echo off
chcp 65001 >nul
setlocal
set "SCRIPT_DIR=%~dp0"
set "PS1=%SCRIPT_DIR%desktop\create_shortcut.ps1"
if not exist "%PS1%" (
  echo [错误] 未找到 "%PS1%"
  pause
  exit /b 1
)
echo 正在生成「DeepSeek-Colab 控制台」桌面与开始菜单快捷方式...
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS1%"
if errorlevel 1 (
  echo [失败] 快捷方式创建失败，请检查上方错误信息。
  pause
  exit /b 1
)
echo.
echo [完成] 已成功创建桌面与开始菜单快捷方式，可直接关闭本窗口。
timeout /t 3 >nul
endlocal
