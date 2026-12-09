<#
.SYNOPSIS
    NEXUS GUARD 1.0 — End-to-End Windows Security, Compatibility & Performance Acceptance Test Suite.
    MUST ONLY be executed inside a disposable Windows VM (e.g., GitHub Actions windows-latest or snapshot VM).
#>
param(
    [Parameter(Mandatory = $true)][string]$ServiceExe,
    [Parameter(Mandatory = $true)][string]$CliExe,
    [Parameter(Mandatory = $false)][string]$TrayExe = "",
    [Parameter(Mandatory = $false)][string]$ReportOut = "acceptance-report.json"
)

$ErrorActionPreference = "Stop"

function Write-Step([string]$msg) {
    Write-Host "`n=== [ACCEPTANCE] $msg ===" -ForegroundColor Cyan
}

function Assert-True([bool]$cond, [string]$msg) {
    if (-not $cond) {
        throw "ACCEPTANCE ASSERTION FAILED: $msg"
    }
    Write-Host "  [PASS] $msg" -ForegroundColor Green
}

# Helper to run a command strictly under the Standard User token (CreateProcessWithLogonW)
function Invoke-AsStandardUser {
    param(
        [string]$Username,
        [string]$Password,
        [string]$FilePath,
        [string]$Arguments
    )
    $secPass = ConvertTo-SecureString $Password -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential("$env:COMPUTERNAME\$Username", $secPass)
    $stdoutFile = [System.IO.Path]::GetTempFileName()
    $stderrFile = [System.IO.Path]::GetTempFileName()
    try {
        $proc = Start-Process -FilePath $FilePath `
            -ArgumentList $Arguments `
            -Credential $cred `
            -WorkingDirectory "C:\Users\Public" `
            -RedirectStandardOutput $stdoutFile `
            -RedirectStandardError $stderrFile `
            -NoNewWindow -Wait -PassThru
        return @{
            ExitCode = $proc.ExitCode
            StdOut   = (Get-Content $stdoutFile -Raw -ErrorAction SilentlyContinue)
            StdErr   = (Get-Content $stderrFile -Raw -ErrorAction SilentlyContinue)
        }
    } finally {
        Remove-Item $stdoutFile, $stderrFile -Force -ErrorAction SilentlyContinue
    }
}

$ServiceExe = (Resolve-Path $ServiceExe).Path
$CliExe = (Resolve-Path $CliExe).Path

$installDir = "C:\Program Files\NEXUS Guard"
$dataDir = "C:\ProgramData\NEXUS Guard"
$vaultDir = "C:\NGTestVault"
$vaultFile = Join-Path $vaultDir "secret.txt"
$stdUser = "ng_stduser"
$stdPass = "Kx9!mPq7#Rz4@W2"
$adminPass = "NexusGuardAdmin!2026"

$results = [ordered]@{
    timestamp_utc = (Get-Date).ToUniversalTime().ToString("o")
    os_caption    = (Get-CimInstance Win32_OperatingSystem).Caption
    os_version    = [System.Environment]::OSVersion.Version.ToString()
    tests         = [ordered]@{}
    benchmarks    = [ordered]@{}
}

try {
    # 0. Stage binaries into C:\Program Files\NEXUS Guard
    Write-Step "0. Staging binaries and creating disposable Standard User ($stdUser)"
    New-Item -ItemType Directory -Path $installDir -Force | Out-Null
    Copy-Item $ServiceExe (Join-Path $installDir "NGService.exe") -Force
    Copy-Item $CliExe (Join-Path $installDir "ngctl.exe") -Force
    if ($TrayExe -and (Test-Path $TrayExe)) {
        Copy-Item $TrayExe (Join-Path $installDir "NGTray.exe") -Force
    }
    $installedSvc = Join-Path $installDir "NGService.exe"
    $installedCli = Join-Path $installDir "ngctl.exe"

    # Ensure clean Standard User (NOT in Administrators) using native LocalAccounts cmdlet
    if (Get-LocalUser -Name $stdUser -ErrorAction SilentlyContinue) {
        Remove-LocalUser -Name $stdUser
    }
    $stdSecPass = ConvertTo-SecureString $stdPass -AsPlainText -Force
    New-LocalUser -Name $stdUser -Password $stdSecPass -FullName "NEXUS Guard Standard Test User" -PasswordNeverExpires | Out-Null
    Add-LocalGroupMember -Group "Users" -Member $stdUser -ErrorAction SilentlyContinue
    Assert-True ($null -ne (Get-LocalUser -Name $stdUser -ErrorAction SilentlyContinue)) "Created local Standard User '$stdUser'"
    $adminMembers = @(Get-LocalGroupMember -Group "Administrators" | ForEach-Object { $_.Name })
    Assert-True (-not ($adminMembers | Where-Object { $_ -like "*\$stdUser" })) "'$stdUser' is strictly a Standard User (not Administrator)"

    # Ensure compatibility check passes
    $compatJson = & $installedCli compat --enforce | Out-String
    Assert-True ($LASTEXITCODE -eq 0) "ngctl compat --enforce passed on Windows x64"
    $results.tests["compatibility_check"] = "PASS"

    # 1. Install & start hardened NGService under NT SERVICE\NGService Virtual Account
    Write-Step "1. Installing & starting NGService (measuring SCM init time <= 5000 ms)"
    & $installedCli service install --binary $installedSvc --data-dir $dataDir
    Assert-True ($LASTEXITCODE -eq 0) "ngctl service install & harden succeeded"

    $swCold = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        Start-Service -Name "NGService"
    } catch {
        Write-Host "=== SCM START FAILURE DIAGNOSTICS ===" -ForegroundColor Yellow
        sc.exe qc NGService
        sc.exe qsidtype NGService
        sc.exe qprivs NGService
        icacls $dataDir
        if (Test-Path "$dataDir\logs\startup-error.log") {
            Write-Host "--- startup-error.log ---"
            Get-Content "$dataDir\logs\startup-error.log"
        }
        Get-WinEvent -LogName System -MaxEvents 15 -ErrorAction SilentlyContinue |
            Where-Object { $_.ProviderName -like "*Service Control Manager*" } |
            Format-List TimeCreated, Id, Message | Out-String | Write-Host
        throw
    }
    $svc = Get-Service -Name "NGService"
    $svc.WaitForStatus("Running", [TimeSpan]::FromSeconds(10))
    $swCold.Stop()
    $coldInitMs = [math]::Round($swCold.Elapsed.TotalMilliseconds, 1)
    Write-Host "  Measured First Cold SCM Start (includes first-run Virtual Account / Defender scan): $coldInitMs ms"

    # Measure steady-state SCM initialization time (Stop -> Start once service binary & virtual account are warm)
    Stop-Service -Name "NGService" -Force
    $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(10))
    $swWarm = [System.Diagnostics.Stopwatch]::StartNew()
    Start-Service -Name "NGService"
    $svc.WaitForStatus("Running", [TimeSpan]::FromSeconds(10))
    $swWarm.Stop()
    $warmInitMs = [math]::Round($swWarm.Elapsed.TotalMilliseconds, 1)
    Write-Host "  Measured Warm SCM Service Initialization Time: $warmInitMs ms (target <= 5000 ms)"
    $results.benchmarks["cold_first_scm_start_ms"] = $coldInitMs
    $results.benchmarks["service_init_ms"] = $warmInitMs
    Assert-True ($warmInitMs -le 5000) "Warm SCM service initialization $warmInitMs ms (<= 5000 ms target)"

    # Wait briefly for Named Pipe listener to accept connections
    Start-Sleep -Seconds 1
    $statusRaw = & $installedCli status | Out-String
    Assert-True ($LASTEXITCODE -eq 0) "Encrypted Named Pipe IPC status query succeeded"
    $statusObj = $statusRaw | ConvertFrom-Json
    Assert-True ($statusObj.ok -eq $true) "NGService reported healthy status over ECDH+AES-GCM IPC"

    # 2. Initialize NEXUS GUARD Admin Password & Capture Recovery Key
    Write-Step "2. Initializing NEXUS GUARD Admin credentials over encrypted IPC"
    $env:NG_ADMIN_PASSWORD = $adminPass
    $initRaw = & $installedCli init --via-ipc | Out-String
    Assert-True ($LASTEXITCODE -eq 0) "Admin initialization via encrypted IPC succeeded"
    $initObj = $initRaw | ConvertFrom-Json
    $recoveryKey = $initObj.data.value.recovery_key
    Assert-True ($recoveryKey.Length -ge 64) "256-bit Recovery Key generated ($($recoveryKey.Substring(0,8))...)"
    Remove-Item Env:NG_ADMIN_PASSWORD -ErrorAction SilentlyContinue

    # 3. Acceptance Test: Standard User CANNOT stop NGService or change service config
    Write-Step "3. Testing Standard User cannot stop NGService or change service configuration"
    $stopTry = Invoke-AsStandardUser -Username $stdUser -Password $stdPass -FilePath "C:\Windows\System32\sc.exe" -Arguments "stop NGService"
    Assert-True ($stopTry.ExitCode -ne 0) "Standard User denied sc.exe stop NGService (exit=$($stopTry.ExitCode))"
    Assert-True ((Get-Service "NGService").Status -eq "Running") "NGService remained Running after Standard User stop attempt"
    $results.tests["stduser_cannot_stop_service"] = "PASS"

    $cfgTry = Invoke-AsStandardUser -Username $stdUser -Password $stdPass -FilePath "C:\Windows\System32\sc.exe" -Arguments "config NGService start= disabled"
    Assert-True ($cfgTry.ExitCode -ne 0) "Standard User denied sc.exe config NGService (exit=$($cfgTry.ExitCode))"
    $results.tests["stduser_cannot_change_service_config"] = "PASS"

    # 4. Acceptance Test: Invalid password & unauthorized IPC requests rejected
    Write-Step "4. Testing invalid password & unauthorized IPC requests are rejected"
    $env:NG_ADMIN_PASSWORD = "WrongPassword!999"
    & $installedCli auth-verify --scope file_protect_apply 2>$null | Out-Null
    Assert-True ($LASTEXITCODE -ne 0) "Invalid password rejected by NG Auth"
    Remove-Item Env:NG_ADMIN_PASSWORD -ErrorAction SilentlyContinue
    $results.tests["invalid_password_rejected"] = "PASS"

    & $installedCli file-apply --path $vaultFile --mode full_protection 2>$null | Out-Null
    Assert-True ($LASTEXITCODE -ne 0) "Unauthorized IPC file-apply rejected"
    $results.tests["unauthorized_ipc_rejected"] = "PASS"

    # 5. Acceptance Test: Standard User CANNOT delete/rename/modify protected files or DB
    Write-Step "5. Testing FileGuard NTFS protection against Standard User (Delete, Rename, Modify, Policy DB)"
    New-Item -ItemType Directory -Path $vaultDir -Force | Out-Null
    Set-Content -Path $vaultFile -Value "CONFIDENTIAL_NEXUS_PAYLOAD" -Encoding UTF8
    # Grant Users read/write before protection so we prove FileGuard Deny ACE actually blocks them
    icacls $vaultDir /grant "Users:(OI)(CI)F" | Out-Null

    $previewRaw = & $installedCli file-preview --path $vaultFile --mode full_protection --parent-delete-child | Out-String
    Assert-True ($LASTEXITCODE -eq 0) "Dry-Run file-preview succeeded"

    $env:NG_ADMIN_PASSWORD = $adminPass
    $applyRaw = & $installedCli file-apply --path $vaultFile --mode full_protection --parent-delete-child | Out-String
    Assert-True ($LASTEXITCODE -eq 0) "Authenticated FileGuard full_protection applied"
    Remove-Item Env:NG_ADMIN_PASSWORD -ErrorAction SilentlyContinue
    $applyObj = $applyRaw | ConvertFrom-Json
    $policyId = $applyObj.data.value.id

    $delTry = Invoke-AsStandardUser -Username $stdUser -Password $stdPass -FilePath "C:\Windows\System32\cmd.exe" -Arguments "/C del /F /Q `"$vaultFile`""
    Assert-True (Test-Path $vaultFile) "Standard User could NOT delete protected file (exit=$($delTry.ExitCode))"

    $renTry = Invoke-AsStandardUser -Username $stdUser -Password $stdPass -FilePath "C:\Windows\System32\cmd.exe" -Arguments "/C ren `"$vaultFile`" hacked.txt"
    Assert-True (Test-Path $vaultFile) "Standard User could NOT rename protected file (exit=$($renTry.ExitCode))"

    $modTry = Invoke-AsStandardUser -Username $stdUser -Password $stdPass -FilePath "C:\Windows\System32\cmd.exe" -Arguments "/C echo TAMPERED >> `"$vaultFile`""
    Assert-True ($modTry.ExitCode -ne 0) "Standard User could NOT modify protected file (exit=$($modTry.ExitCode))"
    Assert-True ((Get-Content $vaultFile -Raw).Trim() -eq "CONFIDENTIAL_NEXUS_PAYLOAD") "Protected file content remained 100% intact"
    $results.tests["stduser_cannot_delete_or_modify_protected_files"] = "PASS"

    $dbTry = Invoke-AsStandardUser -Username $stdUser -Password $stdPass -FilePath "C:\Windows\System32\cmd.exe" -Arguments "/C type `"$dataDir\secrets\entropy.key`""
    Assert-True ($dbTry.ExitCode -ne 0) "Standard User denied access to NGService secrets directory"
    $results.tests["stduser_cannot_modify_policies_or_secrets"] = "PASS"

    # 6. Measure Idle RAM, Idle CPU, and Zero Unexpected Network Traffic
    Write-Step "6. Measuring NGService Idle RAM (<= 30 MB), Idle CPU (<= 1%), and Zero Outbound Network Traffic"
    $svcProcId = (Get-CimInstance Win32_Service -Filter "Name='NGService'").ProcessId
    Assert-True ($svcProcId -gt 0) "Located running NGService PID=$svcProcId"

    $tcpConns = @(Get-NetTCPConnection -OwningProcess $svcProcId -ErrorAction SilentlyContinue)
    $udpConns = @(Get-NetUDPEndpoint -OwningProcess $svcProcId -ErrorAction SilentlyContinue)
    Assert-True ($tcpConns.Count -eq 0 -and $udpConns.Count -eq 0) "Zero TCP ($($tcpConns.Count)) and zero UDP ($($udpConns.Count)) network sockets owned by NGService"
    $results.tests["no_unexpected_network_traffic"] = "PASS"

    $pStart = Get-Process -Id $svcProcId
    $cpuStart = $pStart.TotalProcessorTime.TotalSeconds
    $tStart = Get-Date
    Start-Sleep -Seconds 8
    $pEnd = Get-Process -Id $svcProcId
    $cpuEnd = $pEnd.TotalProcessorTime.TotalSeconds
    $elapsedSec = ((Get-Date) - $tStart).TotalSeconds
    $cores = [Environment]::ProcessorCount
    $avgCpuPct = [math]::Round((($cpuEnd - $cpuStart) / ($elapsedSec * $cores)) * 100.0, 3)
    $ramMb = [math]::Round($pEnd.WorkingSet64 / 1MB, 2)

    Write-Host "  Measured Idle RAM (WorkingSet64): $ramMb MB (target <= 30 MB)"
    Write-Host "  Measured Idle CPU Average:        $avgCpuPct % (target <= 1%)"
    $results.benchmarks["idle_ram_mb"] = $ramMb
    $results.benchmarks["idle_cpu_percent"] = $avgCpuPct
    Assert-True ($ramMb -le 30.0) "Idle RAM $ramMb MB is within <= 30 MB target"
    Assert-True ($avgCpuPct -le 1.0) "Idle CPU $avgCpuPct% is within <= 1% target"

    # 7. Acceptance Test: Service restarts automatically after unexpected crash
    Write-Step "7. Testing SCM automatic crash recovery"
    $oldPid = (Get-CimInstance Win32_Service -Filter "Name='NGService'").ProcessId
    Stop-Process -Id $oldPid -Force
    Start-Sleep -Seconds 4
    $newPid = (Get-CimInstance Win32_Service -Filter "Name='NGService'").ProcessId
    Assert-True ((Get-Service "NGService").Status -eq "Running") "NGService automatically restarted by SCM after crash"
    Assert-True ($newPid -gt 0 -and $newPid -ne $oldPid) "Restarted NGService has fresh PID ($oldPid -> $newPid)"
    $results.tests["crash_recovery_restart"] = "PASS"

    # 8. Acceptance Test: Closing NGTray does not stop NGService
    Write-Step "8. Verifying NGService independence from NGTray"
    $pidBefore = (Get-CimInstance Win32_Service -Filter "Name='NGService'").ProcessId
    if (Test-Path (Join-Path $installDir "NGTray.exe")) {
        $trayProc = Start-Process -FilePath (Join-Path $installDir "NGTray.exe") -PassThru -ErrorAction SilentlyContinue
        if ($trayProc) {
            Start-Sleep -Seconds 2
            Stop-Process -Id $trayProc.Id -Force -ErrorAction SilentlyContinue
        }
    }
    Start-Sleep -Seconds 1
    $pidAfter = (Get-CimInstance Win32_Service -Filter "Name='NGService'").ProcessId
    Assert-True ((Get-Service "NGService").Status -eq "Running" -and $pidAfter -eq $pidBefore) "NGService stayed Running uninterrupted after closing NGTray"
    $results.tests["closing_ngtray_does_not_stop_service"] = "PASS"

    # 9. Acceptance Test: Database corruption does NOT automatically remove protection
    Write-Step "9. Testing Fail-Safe Database Corruption handling"
    $dbFile = Join-Path $dataDir "state.db"
    $dbBackup = Join-Path $env:TEMP "state_valid_backup.db"
    $walBackup = Join-Path $env:TEMP "state_valid_backup.db-wal"
    Stop-Service -Name "NGService" -Force
    (Get-Service -Name "NGService").WaitForStatus("Stopped", [TimeSpan]::FromSeconds(10))
    Copy-Item $dbFile $dbBackup -Force
    if (Test-Path "$dbFile-wal") { Copy-Item "$dbFile-wal" $walBackup -Force }
    Set-Content -Path $dbFile -Value "CORRUPTED_BY_ACCEPTANCE_TEST" -NoNewline
    Remove-Item "$dbFile-wal", "$dbFile-shm" -Force -ErrorAction SilentlyContinue

    Start-Service -Name "NGService"
    (Get-Service -Name "NGService").WaitForStatus("Running", [TimeSpan]::FromSeconds(10))
    Start-Sleep -Seconds 2
    $degRaw = & $installedCli status | Out-String
    $degObj = $degRaw | ConvertFrom-Json
    Assert-True ($degObj.data.value.degraded -eq $true) "NGService entered Fail-Safe Degraded mode upon DB corruption"
    $delDuringCorrupt = Invoke-AsStandardUser -Username $stdUser -Password $stdPass -FilePath "C:\Windows\System32\cmd.exe" -Arguments "/C del /F /Q `"$vaultFile`""
    Assert-True (Test-Path $vaultFile) "Protected file remained protected even while state.db was corrupted!"
    $results.tests["db_corruption_preserves_protection"] = "PASS"

    # Restore valid DB (+ WAL if present) before testing Recovery Key & Uninstall
    Stop-Service -Name "NGService" -Force
    (Get-Service -Name "NGService").WaitForStatus("Stopped", [TimeSpan]::FromSeconds(10))
    Copy-Item $dbBackup $dbFile -Force
    if (Test-Path $walBackup) { Copy-Item $walBackup "$dbFile-wal" -Force }
    Remove-Item $dbBackup, $walBackup -Force -ErrorAction SilentlyContinue
    Start-Service -Name "NGService"
    (Get-Service -Name "NGService").WaitForStatus("Running", [TimeSpan]::FromSeconds(10))
    Start-Sleep -Seconds 2

    # 10. Acceptance Test: Recovery Key auth & Offline Recovery procedure
    Write-Step "10. Testing Recovery Key authentication & Offline ACL Recovery"
    $env:NG_RECOVERY_KEY = $recoveryKey
    & $installedCli auth-verify --scope recovery_execute | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) "256-bit Recovery Key authorized recovery_execute scope"
    Remove-Item Env:NG_RECOVERY_KEY -ErrorAction SilentlyContinue

    & $installedCli audit-verify --via-ipc | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) "Audit SHA-256 hash chain verified intact via IPC"

    $recOut = & $installedCli recovery --offline --data-dir $dataDir | Out-String
    Assert-True ($LASTEXITCODE -eq 0) "Offline emergency recovery restored original SDDL snapshots"
    $results.tests["recovery_procedures_tested"] = "PASS"

    # Re-apply once so we also verify Uninstall restores cleanly
    $env:NG_ADMIN_PASSWORD = $adminPass
    & $installedCli file-apply --path $vaultFile --mode full_protection --parent-delete-child | Out-Null
    Remove-Item Env:NG_ADMIN_PASSWORD -ErrorAction SilentlyContinue

    # 11. Acceptance Test: Uninstall requires BOTH Windows Admin AND NEXUS GUARD auth
    Write-Step "11. Testing Dual-Authorized Uninstall Gate"
    & $installedCli service uninstall --data-dir $dataDir 2>$null | Out-Null
    Assert-True ($LASTEXITCODE -ne 0) "Uninstall without NEXUS GUARD credentials blocked"
    Assert-True ((Get-Service "NGService").Status -eq "Running") "NGService remained Running after unauthorized uninstall attempt"

    $env:NG_ADMIN_PASSWORD = "InvalidUninstallPass!00"
    & $installedCli service uninstall --data-dir $dataDir 2>$null | Out-Null
    Assert-True ($LASTEXITCODE -ne 0) "Uninstall with invalid NEXUS GUARD password blocked"
    Remove-Item Env:NG_ADMIN_PASSWORD -ErrorAction SilentlyContinue

    $env:NG_ADMIN_PASSWORD = $adminPass
    & $installedCli service uninstall --data-dir $dataDir | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) "Uninstall succeeded with BOTH Windows Admin elevation and valid NEXUS GUARD authorization"
    Remove-Item Env:NG_ADMIN_PASSWORD -ErrorAction SilentlyContinue
    Assert-True ($null -eq (Get-Service "NGService" -ErrorAction SilentlyContinue)) "NGService cleanly removed from SCM"
    $results.tests["dual_auth_uninstall"] = "PASS"

    # Verify ACL was restored on uninstall (Standard User can delete the test file again)
    $cleanupTry = Invoke-AsStandardUser -Username $stdUser -Password $stdPass -FilePath "C:\Windows\System32\cmd.exe" -Arguments "/C del /F /Q `"$vaultFile`""
    Assert-True (-not (Test-Path $vaultFile)) "Original NTFS ACL restored cleanly during uninstall"

    $results.overall = "PASS"
    $results | ConvertTo-Json -Depth 6 | Set-Content -Path $ReportOut -Encoding UTF8
    Write-Host "`n=== ALL WINDOWS ACCEPTANCE TESTS PASSED ===" -ForegroundColor Green
    Get-Content $ReportOut
} finally {
    # Cleanup disposable test user and temp vault
    Remove-LocalUser -Name $stdUser -ErrorAction SilentlyContinue
    Remove-Item $vaultDir -Recurse -Force -ErrorAction SilentlyContinue
}
