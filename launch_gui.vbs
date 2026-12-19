' ============================================================
'  DNS Tunnel Manager launcher (Windows, no console window)
'
'  Portable: every path is relative to this file. Python is found in
'    1. .venv\Scripts\pythonw.exe next to this file
'    2. pythonw.exe / pyw.exe on PATH
'
'  By default the GUI starts as administrator (UAC prompt) so TUN mode
'  can be stopped without a second prompt. Pass /normal to start
'  without elevation (tunnel only; TUN will ask for UAC when enabled).
'
'  NOTE: keep this file pure ASCII. VBScript reads .vbs as ANSI.
' ============================================================
Option Explicit

Dim fso, sh, here, gui, src, pyw, i, cand, elevate, a
Dim q, ps1, f, psCmd

Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")

here = fso.GetParentFolderName(WScript.ScriptFullName)
src = here & "\src"
gui = src & "\tunnel_gui.py"

If Not fso.FileExists(gui) Then
    MsgBox "tunnel_gui.py not found:" & vbCrLf & gui, 16, "DNS Tunnel Manager"
    WScript.Quit 1
End If

elevate = True
For Each a In WScript.Arguments
    If LCase(a) = "/normal" Then elevate = False
Next

' ---- locate pythonw.exe ----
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
If Not elevate Then
    sh.CurrentDirectory = src
    sh.Run q & pyw & q & " " & q & gui & q, 0, False
    WScript.Quit 0
End If

' ---- launch elevated ----
' A throwaway .ps1 in %TEMP% lets PowerShell's Start-Process -Verb RunAs
' raise the UAC prompt without relying on ShellExecute.
On Error Resume Next
ps1 = sh.ExpandEnvironmentStrings("%TEMP%") & "\dns_tunnel_manager_launch.ps1"
Set f = fso.CreateTextFile(ps1, True, True)
f.WriteLine "$py  = '" & Replace(pyw, "'", "''") & "'"
f.WriteLine "$gui = '" & Replace(gui, "'", "''") & "'"
f.WriteLine "$wd  = '" & Replace(src, "'", "''") & "'"
f.WriteLine "Start-Process -FilePath $py -ArgumentList ('""' + $gui + '""') -WorkingDirectory $wd -Verb RunAs -WindowStyle Hidden"
f.Close
psCmd = "powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File " & q & ps1 & q
sh.Run psCmd, 0, False
If Err.Number <> 0 Then
    MsgBox "Failed to start:" & vbCrLf & Err.Description, 48, "DNS Tunnel Manager"
    WScript.Quit 1
End If
On Error GoTo 0
WScript.Quit 0

Function OnPath(name)
    Dim rc
    On Error Resume Next
    rc = sh.Run("cmd /c where " & name & " >nul 2>nul", 0, True)
    OnPath = (Err.Number = 0 And rc = 0)
    Err.Clear
    On Error GoTo 0
End Function
