' 中文说明：日常使用双击本文件即可。Windows 用 wscript.exe 运行 .vbs，不会创建控制台窗口；
' 再加上 pythonw.exe，整个过程只有图形界面，也避免误关黑色窗口导致隧道中断。
' 如果双击后没有任何反应，改用 launch_gui.bat，或者在终端运行 python src\tunnel_gui.py 查看报错。
' 默认不请求管理员权限，因为普通代理模式不修改系统网络，没必要给整个程序更高权限。
' DNS Tunnel Manager GUI launcher (no console window, non-elevated by default).
'
' Double-click to start the GUI with standard user privileges.
' To use experimental TUN mode, launch from an Administrator shell or right-click
' a terminal -> "Run as administrator" and run: pythonw.exe src\tunnel_gui.py

' Option Explicit 要求所有变量先用 Dim 声明，拼错变量名时会直接报错。
Option Explicit

Dim fso, sh, here, src, gui, pyw, cand, i, q
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh  = CreateObject("WScript.Shell")

' 以脚本自身所在目录为准，不依赖双击或创建快捷方式时的工作目录。
here = fso.GetParentFolderName(WScript.ScriptFullName)
src  = here & "\src"
gui  = src & "\tunnel_gui.py"

' 只把启动器单独复制到桌面是不能用的，要保留整个项目目录；桌面上可以放本文件的快捷方式。
' MsgBox 的 16 表示错误图标。
If Not fso.FileExists(gui) Then
    MsgBox "tunnel_gui.py not found:" & vbCrLf & gui, 16, "DNS Tunnel Manager"
    WScript.Quit 1
End If

pyw = ""
' Python 查找顺序与 launch_gui.bat 相同：项目内 .venv -> pythonw.exe -> pyw.exe。
' 操作提示：要指定固定的 Python，可在本段选择逻辑结束后新增一行赋值，
' 例如 pyw = "D:\Python38\pythonw.exe"，并同步修改 launch_gui.bat。
If fso.FileExists(here & "\.venv\Scripts\pythonw.exe") Then
    pyw = here & "\.venv\Scripts\pythonw.exe"
Else
    cand = Array("pythonw.exe", "pyw.exe")
    For i = 0 To UBound(cand)
        If OnPath(cand(i)) Then
            pyw = cand(i)
            Exit For
        End If
    Next
End If

If pyw = "" Then
    MsgBox "pythonw.exe not found." & vbCrLf & vbCrLf & _
           "Install Python 3.8+ (with the py launcher) or create .venv in this folder.", _
           16, "DNS Tunnel Manager"
    WScript.Quit 1
End If

' Chr(34) 是英文双引号。用双引号包住路径，防止路径中的空格把命令拆开。
q = Chr(34)
sh.CurrentDirectory = src
' 参数 0 表示隐藏启动的窗口；False 表示不等待程序结束，启动器随即退出，图形界面继续运行。
sh.Run q & pyw & q & " " & q & gui & q, 0, False
WScript.Quit 0

' 检查某个命令是否在 PATH 中：where 返回 0 表示找到。On Error Resume Next 防止检测出错时弹窗中断。
' 此处的 True 表示等待检测命令执行完，才能读到返回码。
Function OnPath(name)
    Dim rc
    On Error Resume Next
    rc = sh.Run("cmd /c where " & name & " >nul 2>nul", 0, True)
    OnPath = (Err.Number = 0 And rc = 0)
    Err.Clear
    On Error GoTo 0
End Function
