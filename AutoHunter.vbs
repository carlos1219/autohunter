' Lanzador de AutoHunter: arranca el panel (oculto) si no está corriendo y lo abre como app.
Option Explicit
Dim sh, fso, dir, url, http, up, i, browser
Set sh  = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
dir = fso.GetParentFolderName(WScript.ScriptFullName)
url = "http://127.0.0.1:8765"

Function PanelUp()
  On Error Resume Next
  Dim h : Set h = CreateObject("MSXML2.XMLHTTP")
  h.Open "GET", url & "/api/log?n=1", False
  h.Send
  PanelUp = (Err.Number = 0 And h.Status = 200)
  On Error GoTo 0
End Function

If Not PanelUp() Then
  sh.CurrentDirectory = dir
  sh.Run """%LOCALAPPDATA%\Programs\Python\Python311\pythonw.exe"" """ & dir & "\dashboard.py"" 8765", 0, False
  For i = 1 To 40
    WScript.Sleep 250
    If PanelUp() Then Exit For
  Next
End If

browser = "C:\Program Files\Google\Chrome\Application\chrome.exe"
If Not fso.FileExists(browser) Then browser = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
sh.Run """" & browser & """ --app=" & url & " --window-size=1440,920", 1, False
