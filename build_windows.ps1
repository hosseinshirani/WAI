<#
.SYNOPSIS
    Build single-file Windows x64 executables for WAI (Desktop App + CLI Agent).
.DESCRIPTION
    Produces zero-dependency single-file executables in .\dist\:
      - WAI-Windows-x64.exe        (Full WAI local/server app with embedded web UI)
      - WAI-Agent-Windows-x64.exe  (Standalone CLI & Watchdog agent)
#>
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $Root

try {
    $Py = Join-Path $Root ".venv\Scripts\python.exe"
    $PyInstaller = Join-Path $Root ".venv\Scripts\pyinstaller.exe"
    if (-not (Test-Path $PyInstaller)) {
        Write-Host "Installing PyInstaller into .venv..." -ForegroundColor Cyan
        & $Py -m pip install -q pyinstaller
    }

    $CommonHidden = @(
        "--hidden-import", "uvicorn.logging",
        "--hidden-import", "uvicorn.loops",
        "--hidden-import", "uvicorn.loops.auto",
        "--hidden-import", "uvicorn.protocols",
        "--hidden-import", "uvicorn.protocols.http",
        "--hidden-import", "uvicorn.protocols.http.auto",
        "--hidden-import", "uvicorn.protocols.http.h11_impl",
        "--hidden-import", "uvicorn.protocols.http.httptools_impl",
        "--hidden-import", "uvicorn.protocols.websockets",
        "--hidden-import", "uvicorn.protocols.websockets.auto",
        "--hidden-import", "uvicorn.lifespan",
        "--hidden-import", "uvicorn.lifespan.on",
        "--hidden-import", "uvicorn.lifespan.off",
        "--hidden-import", "anyio._backends._asyncio",
        "--collect-data", "certifi"
    )

    Write-Host "[1/2] Building WAI-Windows-x64.exe ..." -ForegroundColor Cyan
    & $PyInstaller --noconfirm --clean --onefile --console `
        --name "WAI-Windows-x64" `
        --paths "src" `
        --add-data "web;web" `
        --add-data "src\wai\standalone_agent.py;src\wai" `
        @CommonHidden `
        "main.py"
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed for WAI-Windows-x64.exe" }

    Write-Host "[2/2] Building WAI-Agent-Windows-x64.exe ..." -ForegroundColor Cyan
    & $PyInstaller --noconfirm --clean --onefile --console `
        --name "WAI-Agent-Windows-x64" `
        --paths "src" `
        --collect-data "certifi" `
        --hidden-import "anyio._backends._asyncio" `
        "agent.py"
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed for WAI-Agent-Windows-x64.exe" }

    Write-Host "`nBuilt Windows single-file executables:" -ForegroundColor Green
    Get-ChildItem (Join-Path $Root "dist\*.exe") | Select-Object Name, @{N='MB';E={[math]::Round($_.Length/1MB,2)}}, LastWriteTime | Format-Table -AutoSize
} finally {
    Pop-Location
}
