$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$sourceRoot = Join-Path $repoRoot "src"
$venvPython = Join-Path $repoRoot ".venv\Scripts\python.exe"

$env:PYTHONPATH = $sourceRoot

if (Test-Path $venvPython) {
    $python = $venvPython
} else {
    $python = "python"
}

& $python -m threatstream @args
exit $LASTEXITCODE
