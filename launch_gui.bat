@echo off
rem 中文说明：本文件用普通权限启动图形界面，和 launch_gui.vbs 启动的是同一个程序。
rem 区别是找不到 Python 时，本文件会暂停并显示提示，适合用来排查启动问题。
rem 需要 TUN 模式时，请以管理员身份打开终端，在本目录运行 pythonw.exe src\tunnel_gui.py。
rem DNS Tunnel Manager launcher (portable, paths relative to this file).
rem Starts without elevation (launch_gui.vbs also launches non-elevated; run as Administrator manually if you need TUN mode).
rem setlocal 让下面设置的变量只在本脚本内有效，结束后自动恢复。
setlocal
rem %~dp0 是本 bat 文件所在的目录（末尾带反斜杠）。用它定位文件，整个项目文件夹可以随意移动。
set "HERE=%~dp0"
set "PYW="
rem 查找顺序：项目内 .venv -> PATH 里的 pythonw -> Python 启动器 pyw。
rem pythonw.exe 是不带控制台的 Python，运行界面时不会多出一个黑色窗口。
rem 操作提示：如果你的系统 PATH 里没有 Python，可以在项目根目录创建 .venv，
rem 或把下面第一行改成你的 pythonw.exe 完整路径；改的时候 launch_gui.vbs 也要一起改。
if exist "%HERE%.venv\Scripts\pythonw.exe" set "PYW=%HERE%.venv\Scripts\pythonw.exe"
if not defined PYW (where pythonw >nul 2>nul && set "PYW=pythonw")
if not defined PYW (where pyw >nul 2>nul && set "PYW=pyw")
if not defined PYW (
  rem pause 让窗口停住，否则双击运行时错误信息会一闪而过。
  echo pythonw.exe not found. Install Python 3.8+ or create .venv in this folder.
  pause
  exit /b 1
)
rem /d 表示可以同时切换盘符和目录。
cd /d "%HERE%src"
rem start 的第一个带引号参数是窗口标题，所以这里写一个空的 ""，后面才是要运行的程序，不能省略。
rem 路径都加引号，目录里有空格也能正常启动。
start "" "%PYW%" "%HERE%src\tunnel_gui.py"
endlocal
