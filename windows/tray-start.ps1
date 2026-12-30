$ErrorActionPreference = "Stop"
$folder = Join-Path $env:RUNNER_TEMP ("Plastun tray " + [guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $folder | Out-Null
$exe = Join-Path $folder "Plastun.exe"
Copy-Item dist/windows/Plastun.exe $exe
$data = Join-Path $folder "plastun-data"
New-Item -ItemType Directory -Path $data | Out-Null
Set-Content -LiteralPath (Join-Path $data "sources.json") -Encoding ascii -Value '{"preview_enabled":false,"automatic_updates":false}'
$second = $null
$proc = Start-Process -FilePath $exe -ArgumentList "--tray" -PassThru
try {
    $lock = Join-Path $folder 'plastun-data/instance.lock'
    $started = $false
    for ($i=0; $i -lt 60; $i++) {
        if ($proc.HasExited) { throw "Tray exited before startup" }
        if (Test-Path $lock) { $started = $true; break }
        Start-Sleep 1
    }
    if (-not $started) { throw "Tray did not acquire the instance lock" }
    Start-Sleep 8
    if ($proc.HasExited) { throw "Tray startup failed" }
    if (Test-Path (Join-Path $folder "plastun-data/proxy-backup.json")) {
        throw "Unexpected automatic proxy activation"
    }
    $second = Start-Process -FilePath $exe -ArgumentList "--tray" -PassThru
    if (-not $second.WaitForExit(60000)) { throw "Second instance remained active" }
    if ($second.ExitCode -eq 0 -or $proc.HasExited) { throw "Unexpected duplicate instance result" }
    if (Test-Path (Join-Path $data "proxy-backup.json")) { throw "Second launch changed proxy" }
    $command = python windows/check-tray.py --autostart $exe
    if ($LASTEXITCODE -ne 0 -or $command -cne ('"' + $exe + '" --tray')) {
        throw "Invalid registry command for the packaged EXE"
    }
    taskkill.exe /PID $proc.Id /T /F | Out-Null
    if (-not $proc.WaitForExit(15000)) { throw "Tray process tree survived termination" }
    # Leave the instance file in place to reproduce an interrupted session.
    $proc = Start-Process -FilePath $exe -ArgumentList ($command.Substring($exe.Length + 3)) -PassThru
    Start-Sleep 10
    if ($proc.HasExited) { throw "Packaged autostart after forced exit failed" }
    # A stale lock file alone is not proof of a working instance.
    $second = Start-Process -FilePath $exe -ArgumentList "--tray" -PassThru
    if (-not $second.WaitForExit(60000)) { throw "Duplicate after recovery remained active" }
    if ($second.ExitCode -eq 0 -or $proc.HasExited) { throw "Autostart lost instance ownership" }
    if (Test-Path (Join-Path $data "proxy-backup.json")) { throw "Autostart changed proxy" }
    Write-Output "Packaged tray launch, duplicate rejection and autostart recovery passed"
} finally {
    if ($null -ne $second -and -not $second.HasExited) { taskkill.exe /PID $second.Id /T /F | Out-Null }
    if (-not $proc.HasExited) { taskkill.exe /PID $proc.Id /T /F | Out-Null }
    $proc.WaitForExit(15000) | Out-Null
    Remove-Item -Recurse -Force $folder -ErrorAction SilentlyContinue
}
