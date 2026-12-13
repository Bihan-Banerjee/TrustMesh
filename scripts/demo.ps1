# TrustMesh end-to-end demo (Windows PowerShell).
# Runs the full pipeline against the starter-org scenario using the CLI.
#
#   pwsh scripts/demo.ps1
#
# Assumes the package is installed in .venv (see the README quick start).

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$trustmesh = Join-Path $root ".venv\Scripts\trustmesh.exe"
if (-not (Test-Path $trustmesh)) { $trustmesh = "trustmesh" }

function Section($title) {
    Write-Host ""
    Write-Host ("=" * 70) -ForegroundColor DarkGray
    Write-Host "  $title" -ForegroundColor Cyan
    Write-Host ("=" * 70) -ForegroundColor DarkGray
}

Section "1. Which matcher backend is active"
& $trustmesh version

Section "2. Materialize the built-in scenarios"
& $trustmesh scenarios list
& $trustmesh scenarios emit

Section "3. Find, score, and explain escalation paths"
& $trustmesh analyze scenarios\starter-org\environment.json --explain

Section "4. Remediate: recommend fixes and measure the effect"
& $trustmesh remediate scenarios\starter-org\environment.json --diff

Section "5. Temporal drift: how the attack surface grew over time"
& $trustmesh timeline starter-org

Section "6. Plain-language stakeholder report (deterministic)"
& $trustmesh report scenarios\starter-org\environment.json

Write-Host ""
Write-Host "Demo complete. Run 'trustmesh serve --dev --ui' for the API and web console (bundle it first with 'python scripts/bundle_ui.py' in a source checkout), or 'npm run dev' in frontend/." -ForegroundColor Green
