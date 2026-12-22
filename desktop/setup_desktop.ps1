$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$VenvDir = Join-Path $PSScriptRoot ".venv"

if (Get-Command uv -ErrorAction SilentlyContinue) {
    if (-not (Test-Path (Join-Path $VenvDir "Scripts\python.exe"))) {
        uv venv --python 3.11 $VenvDir
    }
    uv pip install --python (Join-Path $VenvDir "Scripts\python.exe") -r (Join-Path $PSScriptRoot "requirements-desktop.txt")
} else {
    if (-not (Test-Path (Join-Path $VenvDir "Scripts\python.exe"))) {
        python -m venv $VenvDir
    }
    & (Join-Path $VenvDir "Scripts\python.exe") -m pip install -r (Join-Path $PSScriptRoot "requirements-desktop.txt")
}

& (Join-Path $VenvDir "Scripts\python.exe") (Join-Path $PSScriptRoot "icon_gen.py")
Write-Host "Desktop environment ready at $VenvDir" -ForegroundColor Green
Write-Host "Launch with: python llm.py desktop"
