' DNS Tunnel Manager GUI launcher (no console window, non-elevated by default).
'
' Double-click to start the GUI with standard user privileges.
' To use experimental TUN mode, launch from an Administrator shell or right-click
' a terminal -> "Run as administrator" and run: pythonw.exe src\tunnel_gui.py

Option Explicit

Dim fso, sh, here, src, gui, pyw, cand, i, q
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh  = CreateObject("WScript.Shell")

here = fso.GetParentFolderName(WScript.ScriptFullName)
src  = here & "\src"
gui  = src & "\tunnel_gui.py"

If Not fso.FileExists(gui) Then
    MsgBox "tunnel_gui.py not found:" & vbCrLf & gui, 16, "DNS Tunnel Manager"
    WScript.Quit 1
End If

pyw = ""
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

q = Chr(34)
sh.CurrentDirectory = src
sh.Run q & pyw & q & " " & q & gui & q, 0, False
WScript.Quit 0

Function OnPath(name)
    Dim rc
    On Error Resume Next
    rc = sh.Run("cmd /c where " & name & " >nul 2>nul", 0, True)
    OnPath = (Err.Number = 0 And rc = 0)
    Err.Clear
    On Error GoTo 0
End Function
