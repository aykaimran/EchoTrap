# EchoTrap task runner for Windows PowerShell.
# Usage:  ./tasks.ps1 <task>    e.g.  ./tasks.ps1 test
param([string]$task = "help")

$py = ".\.venv\Scripts\python.exe"

switch ($task) {
    "setup" {
        python -m venv .venv
        & $py -m pip install -r requirements-dev.txt
    }
    "certs" { bash generate_certs.sh }
    "test"  { & $py -m pytest -q }
    "smoke" { & $py scripts/smoke.py }
    "demo-advanced" { & $py scripts/advanced_demo.py }
    "run-attack" {
        Write-Host "Terminal A:  $py phase1_attack/evil_proxy.py"
        Write-Host "Terminal B:  $py phase1_attack/victim_app.py"
        Write-Host "Then open http://127.0.0.1:5000"
    }
    "run-secure" {
        Write-Host "Terminal A:  $py phase2_defense/secure_gateway.py"
        Write-Host "Terminal B:  $py phase2_defense/secure_app.py"
        Write-Host "Then open http://127.0.0.1:5001"
    }
    default { Write-Host "tasks: setup | certs | test | smoke | demo-advanced | run-attack | run-secure" }
}
