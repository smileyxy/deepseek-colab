Option Explicit
' Pure-ASCII zero-console Windows launcher for DeepSeek-Colab Desktop Console.
' Safe to sync via Nextcloud across PCs: if desktop\.venv is missing, runs one-time setup first.
Dim fso, sh, repoRoot, pyw, app, psCmd
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")
repoRoot = fso.GetParentFolderName(WScript.ScriptFullName)
pyw = repoRoot & "\desktop\.venv\Scripts\pythonw.exe"
app = repoRoot & "\desktop\win_app.py"
sh.CurrentDirectory = repoRoot
If fso.FileExists(pyw) Then
    sh.Run """" & pyw & """ """ & app & """", 1, False
Else
    psCmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command ""Set-Location -LiteralPath '" & repoRoot & "'; & '.\desktop\setup_desktop.ps1'; & '.\desktop\create_shortcut.ps1'; Start-Process -FilePath '.\desktop\.venv\Scripts\pythonw.exe' -ArgumentList '.\desktop\win_app.py' -WorkingDirectory '" & repoRoot & "'"""
    sh.Run psCmd, 1, False
End If
