$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$DesktopDir = $PSScriptRoot
$LauncherVbs = Join-Path $RepoRoot "DeepSeek-Colab 控制台.vbs"
$WscriptExe = Join-Path $env:SystemRoot "System32\wscript.exe"
$IconPath = Join-Path $DesktopDir "assets\app.ico"
$Targets = @(
    (Join-Path ([Environment]::GetFolderPath("Desktop")) "DeepSeek-Colab 控制台.lnk"),
    (Join-Path ([Environment]::GetFolderPath("Programs")) "DeepSeek-Colab 控制台.lnk")
)

$WshShell = New-Object -ComObject WScript.Shell
foreach ($ShortcutPath in $Targets) {
    $ParentDir = Split-Path -Parent $ShortcutPath
    if (-not (Test-Path $ParentDir)) {
        New-Item -ItemType Directory -Path $ParentDir -Force | Out-Null
    }
    $Shortcut = $WshShell.CreateShortcut($ShortcutPath)
    $Shortcut.TargetPath = $WscriptExe
    $Shortcut.Arguments = '"' + $LauncherVbs + '"'
    $Shortcut.WorkingDirectory = $RepoRoot
    if (Test-Path $IconPath) { $Shortcut.IconLocation = $IconPath }
    $Shortcut.Description = "DeepSeek-V4.1 (1214/1017) Colab G4 Desktop Console"
    $Shortcut.Save()
    Write-Host "Created shortcut: $ShortcutPath" -ForegroundColor Green
}

# Notify Windows Explorer to refresh cached shortcut icons immediately
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class ShellRefresh {
    [DllImport("shell32.dll")]
    public static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);
}
"@ -ErrorAction SilentlyContinue
if ([System.Management.Automation.PSTypeName]'ShellRefresh'.Type) {
    [ShellRefresh]::SHChangeNotify(0x08000000, 0x0000, [IntPtr]::Zero, [IntPtr]::Zero)
}
