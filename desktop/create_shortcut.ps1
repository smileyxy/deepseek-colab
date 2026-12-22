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
