Option Explicit
Dim fso, ws, base, launcher, args, cmd
Set fso = CreateObject("Scripting.FileSystemObject")
Set ws = CreateObject("WScript.Shell")
base = fso.GetParentFolderName(WScript.ScriptFullName)
launcher = ws.ExpandEnvironmentStrings("%WINDIR%\pyw.exe")
args = " -3"
If Not fso.FileExists(launcher) Then
  launcher = "pythonw.exe"
  args = ""
End If
ws.CurrentDirectory = base
cmd = """" & launcher & """" & args & " """ & base & "\app.py"" --open"
ws.Run cmd, 0, False