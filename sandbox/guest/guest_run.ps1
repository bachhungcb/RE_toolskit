<#
  guest_run.ps1 - runs INSIDE the Windows analysis VM (Windows PowerShell 5.1).

  Basic dynamic analysis as in Practical Malware Analysis ch.3, automated:
    1. "before" snapshots: registry keys (Regshot step), Autoruns, files,
       processes, services, DNS cache
    2. start Process Monitor (backing file, quiet, minimized)
    3. launch the sample (DLL via rundll32 <dll>,<export>)
    4. wait the configured time
    5. stop Procmon, take "after" snapshots, copy dropped files
    6. export Procmon PML -> CSV, zip everything to <WorkDir>\out.zip
    7. write <WorkDir>\done.flag (the host controller polls for it)

  Started by the host controller with vmrun runProgramInGuest. Needs an
  administrator account with UAC disabled (Procmon loads a driver).
  Keep this file ASCII: PowerShell 5.1 reads BOM-less files as ANSI.
#>
param(
    [Parameter(Mandatory = $true)][string]$Sample,
    # The host only ever handles the sample XOR-encoded ($Sample + ".x"); decoded here.
    [string]$XorKey = "",
    [int]$Duration = 120,
    [string]$Arguments = "",
    [string]$DllExport = "",
    [string]$ToolsDir = "C:\Tools",
    [string]$WorkDir = "C:\Sandbox",
    [switch]$NoAutoruns,
    [switch]$DumpProcesses,
    [int]$MaxDropMB = 100
)

$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"
$out = Join-Path $WorkDir "out"
$doneFlag = Join-Path $WorkDir "done.flag"
$startedFlag = Join-Path $WorkDir "started.flag"
Remove-Item -Force -ErrorAction SilentlyContinue $doneFlag, $startedFlag, (Join-Path $WorkDir "out.zip")
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $out
New-Item -ItemType Directory -Force -Path $out | Out-Null
$logFile = Join-Path $out "guest.log"
$errors = New-Object System.Collections.ArrayList

function Log([string]$m) {
    $line = "{0} {1}" -f (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ"), $m
    Add-Content -Path $logFile -Value $line -Encoding UTF8
}
function Fail([string]$m) { Log "ERROR $m"; [void]$errors.Add($m) }

Add-Type -TypeDefinition @"
public static class SbxXor {
    public static void Apply(byte[] data, byte[] key) {
        for (int i = 0; i < data.Length; i++) { data[i] ^= key[i % key.Length]; }
    }
}
"@
function Get-KeyBytes([string]$hex) {
    $k = New-Object byte[] ($hex.Length / 2)
    for ($i = 0; $i -lt $k.Length; $i++) { $k[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16) }
    return ,$k
}

function Find-Tool([string[]]$names) {
    foreach ($n in $names) {
        $direct = Join-Path $ToolsDir $n
        if (Test-Path $direct) { return $direct }
        $p = Get-ChildItem -Path $ToolsDir -Recurse -Filter $n -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($p) { return $p.FullName }
    }
    return $null
}

# ---- what to snapshot -------------------------------------------------------
# Keys where malware persists or changes security settings (PMA ch.11).
# Procmon records every registry write anyway; this is the Regshot-style view.
$RegKeys = @(
    "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx",
    "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies",
    "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellServiceObjectDelayLoad",
    "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects",
    "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
    "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
    "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
    "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SvcHost",
    "HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components",
    "HKLM\SOFTWARE\Policies",
    "HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions",
    "HKLM\SYSTEM\CurrentControlSet\Services",
    "HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
    "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders",
    "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager",
    "HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot",
    "HKCU\Software"
)
$WatchRecursive = @($env:USERPROFILE, "C:\ProgramData", "C:\Windows\Temp", "C:\Users\Public",
                    "C:\Windows\System32\Tasks", "C:\Windows\Tasks")
$WatchFlat = @("C:\", "C:\Windows", "C:\Windows\System32", "C:\Windows\SysWOW64",
               "C:\Windows\System32\drivers", "C:\Windows\System32\drivers\etc", $WorkDir)

function Snap-Registry([string]$tag) {
    $i = 0
    foreach ($k in $RegKeys) {
        $f = Join-Path $out ("reg_{0}_{1:D2}.reg" -f $tag, $i)
        & reg.exe export $k $f /y 2>$null | Out-Null
        $i++
    }
}

function Snap-Files([string]$tag) {
    $rows = New-Object System.Collections.ArrayList
    $skip = $out.ToLower()
    foreach ($d in $WatchRecursive) {
        if (-not (Test-Path $d)) { continue }
        Get-ChildItem -Path $d -Recurse -Force -File -ErrorAction SilentlyContinue | ForEach-Object {
            if (-not $_.FullName.ToLower().StartsWith($skip)) {
                [void]$rows.Add([pscustomobject]@{ Path = $_.FullName; Size = $_.Length; Ticks = $_.LastWriteTimeUtc.Ticks })
            }
        }
    }
    foreach ($d in $WatchFlat) {
        if (-not (Test-Path $d)) { continue }
        Get-ChildItem -Path $d -Force -File -ErrorAction SilentlyContinue | ForEach-Object {
            [void]$rows.Add([pscustomobject]@{ Path = $_.FullName; Size = $_.Length; Ticks = $_.LastWriteTimeUtc.Ticks })
        }
    }
    $rows | Sort-Object Path -Unique | Export-Csv -NoTypeInformation -Encoding UTF8 (Join-Path $out "files_$tag.csv")
    return $rows
}

function Snap-System([string]$tag) {
    Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine |
        Export-Csv -NoTypeInformation -Encoding UTF8 (Join-Path $out "procs_$tag.csv")
    Get-CimInstance Win32_Service | Select-Object Name, DisplayName, State, StartMode, PathName |
        Export-Csv -NoTypeInformation -Encoding UTF8 (Join-Path $out "services_$tag.csv")
    try {
        Get-DnsClientCache -ErrorAction Stop | Select-Object Entry, Data, Type |
            Export-Csv -NoTypeInformation -Encoding UTF8 (Join-Path $out "dnscache_$tag.csv")
    } catch { Fail "dns cache: $_" }
    if ($tag -eq "after") {
        try {
            Get-NetTCPConnection -ErrorAction Stop |
                Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess |
                Export-Csv -NoTypeInformation -Encoding UTF8 (Join-Path $out "tcp_after.csv")
        } catch { Fail "tcp: $_" }
    }
}

function Snap-Autoruns([string]$tag) {
    if ($NoAutoruns -or -not $autoruns) { return }
    $f = Join-Path $out "autoruns_$tag.csv"
    # -a * all entry types, -c CSV, -h hashes; no -s (signature checks need internet)
    $p = Start-Process -FilePath $autoruns -ArgumentList "-accepteula -nobanner -a * -c -h -o `"$f`" *" `
        -WindowStyle Hidden -PassThru -Wait
    if (-not (Test-Path $f)) { Fail "autorunsc produced no output (exit $($p.ExitCode))" }
}

function Is-PE([string]$path) {
    try {
        $fs = [System.IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
        $b = New-Object byte[] 2
        [void]$fs.Read($b, 0, 2); $fs.Close()
        return ($b[0] -eq 0x4D -and $b[1] -eq 0x5A)
    } catch { return $false }
}

$meta = [ordered]@{
    sample_guest_path = $Sample
    sample_name       = [System.IO.Path]::GetFileName($Sample)
    workdir           = $WorkDir
    duration          = $Duration
    computer          = $env:COMPUTERNAME
    user              = $env:USERNAME
    os                = (Get-CimInstance Win32_OperatingSystem).Caption + " " + [Environment]::OSVersion.Version.ToString()
    is_admin          = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    launcher          = ""
    launcher_pid      = $null
    launch_command    = ""
    start_utc         = ""
    end_utc           = ""
    exit_code         = $null
    procmon           = $false
    errors            = $errors
}

$status = "ok"
try {
    Log "guest_run start, sample=$Sample duration=$Duration admin=$($meta.is_admin)"
    if (-not $meta.is_admin) { Fail "not running as administrator: Procmon will not start (disable UAC, use an admin account)" }
    $key = $null
    if ($XorKey) {
        $key = Get-KeyBytes $XorKey
        $enc = "$Sample.x"
        if (-not (Test-Path $enc)) { throw "encoded sample not found: $enc" }
        $bytes = [System.IO.File]::ReadAllBytes($enc)
        [SbxXor]::Apply($bytes, $key)
        [System.IO.File]::WriteAllBytes($Sample, $bytes)
        Remove-Item -Force $enc
        $bytes = $null
        Log "sample decoded ($((Get-Item $Sample).Length) bytes)"
    }
    if (-not (Test-Path $Sample)) { throw "sample not found: $Sample" }

    $procmon = Find-Tool @("Procmon64.exe", "Procmon.exe")
    $autoruns = Find-Tool @("autorunsc64.exe", "autorunsc.exe")
    $procdump = Find-Tool @("procdump64.exe", "procdump.exe")
    if (-not $procmon) { Fail "Procmon not found under $ToolsDir" }
    if (-not $autoruns) { Fail "autorunsc not found under $ToolsDir" }

    # 1. before
    Log "snapshot before"
    Snap-Registry "before"
    $filesBefore = Snap-Files "before"
    Snap-System "before"
    Snap-Autoruns "before"

    # 2. Procmon
    $pml = Join-Path $out "procmon.pml"
    if ($procmon) {
        Start-Process -FilePath $procmon -ArgumentList "/AcceptEula /Quiet /Minimized /BackingFile `"$pml`"" | Out-Null
        Start-Process -FilePath $procmon -ArgumentList "/WaitForIdle" -Wait | Out-Null
        Start-Sleep -Seconds 2
        $meta.procmon = [bool](Get-Process -Name "Procmon*" -ErrorAction SilentlyContinue)
        if (-not $meta.procmon) { Fail "Procmon did not start" }
    }

    # 3. launch (PMA ch.3: DLLs through rundll32 <dll>,<export>)
    $ext = [System.IO.Path]::GetExtension($Sample).ToLower()
    $file = $Sample
    $argList = $Arguments
    switch ($ext) {
        ".dll" { $exp = $(if ($DllExport) { $DllExport } else { "#1" })
                 $file = "$env:WINDIR\System32\rundll32.exe"; $argList = ("`"{0}`",{1} {2}" -f $Sample, $exp, $Arguments).Trim() }
        ".ps1" { $file = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
                 $argList = ("-NoProfile -ExecutionPolicy Bypass -File `"{0}`" {1}" -f $Sample, $Arguments).Trim() }
        { $_ -in ".bat", ".cmd" } { $file = "$env:WINDIR\System32\cmd.exe"; $argList = ("/c `"`"{0}`" {1}`"" -f $Sample, $Arguments) }
        { $_ -in ".vbs", ".vbe", ".js", ".jse", ".wsf" } { $file = "$env:WINDIR\System32\wscript.exe"; $argList = ("`"{0}`" {1}" -f $Sample, $Arguments).Trim() }
        ".hta" { $file = "$env:WINDIR\System32\mshta.exe"; $argList = "`"$Sample`"" }
        ".msi" { $file = "$env:WINDIR\System32\msiexec.exe"; $argList = "/i `"$Sample`" /qn" }
        ".cpl" { $file = "$env:WINDIR\System32\control.exe"; $argList = "`"$Sample`"" }
    }
    $meta.launcher = [System.IO.Path]::GetFileName($file)
    $meta.launch_command = ("`"{0}`" {1}" -f $file, $argList).Trim()
    $meta.start_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    Log "launch: $($meta.launch_command)"
    $sp = @{ FilePath = $file; PassThru = $true; WorkingDirectory = (Split-Path -Parent $Sample) }
    if ($argList) { $sp.ArgumentList = $argList }
    $proc = $null
    try { $proc = Start-Process @sp } catch { Fail "launch failed: $_" }
    if ($proc) { $meta.launcher_pid = $proc.Id }
    Set-Content -Path $startedFlag -Value $meta.start_utc -Encoding ASCII   # host starts screenshots now

    # 4. wait
    $deadline = (Get-Date).AddSeconds($Duration)
    while ((Get-Date) -lt $deadline) { Start-Sleep -Seconds 2 }
    $meta.end_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    if ($proc -and $proc.HasExited) { $meta.exit_code = $proc.ExitCode }
    Log "run finished (exited=$($proc -and $proc.HasExited))"

    # optional: full dumps of processes that appeared during the run (-> Volatility/strings later)
    if ($DumpProcesses -and $procdump) {
        $beforeIds = @{}
        Import-Csv (Join-Path $out "procs_before.csv") | ForEach-Object { $beforeIds[$_.ProcessId] = 1 }
        New-Item -ItemType Directory -Force -Path (Join-Path $out "dumps") | Out-Null
        Get-CimInstance Win32_Process | Where-Object { -not $beforeIds.ContainsKey([string]$_.ProcessId) -and $_.Name -notlike "Procmon*" } |
            Select-Object -First 5 | ForEach-Object {
                $d = Join-Path $out ("dumps\{0}_{1}.dmp" -f $_.ProcessId, $_.Name)
                Start-Process -FilePath $procdump -ArgumentList "-accepteula -ma $($_.ProcessId) `"$d`"" -WindowStyle Hidden -Wait | Out-Null
            }
    }

    # 5. stop Procmon, after snapshots
    if ($procmon -and $meta.procmon) {
        Start-Process -FilePath $procmon -ArgumentList "/Terminate" -Wait | Out-Null
        Start-Sleep -Seconds 3
    }
    Log "snapshot after"
    Snap-Registry "after"
    $filesAfter = Snap-Files "after"
    Snap-System "after"
    Snap-Autoruns "after"

    # dropped / modified files (copied out for hashing and later static triage)
    $old = @{}
    foreach ($r in $filesBefore) { $old[$r.Path.ToLower()] = $r }
    $dropDir = Join-Path $out "dropped"
    New-Item -ItemType Directory -Force -Path $dropDir | Out-Null
    $budget = [int64]$MaxDropMB * 1MB
    $dropRows = New-Object System.Collections.ArrayList
    $n = 0
    foreach ($r in ($filesAfter | Sort-Object Path -Unique)) {
        $k = $r.Path.ToLower()
        if ($k -eq $Sample.ToLower()) { continue }
        $st = $null
        if (-not $old.ContainsKey($k)) { $st = "new" }
        elseif ($old[$k].Ticks -ne $r.Ticks -or $old[$k].Size -ne $r.Size) { $st = "modified" }
        if (-not $st) { continue }
        $hash = ""; $saved = ""
        try { $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $r.Path -ErrorAction Stop).Hash } catch {}
        $isPe = Is-PE $r.Path
        if ($r.Size -le 20MB -and $r.Size -le $budget -and $n -lt 200) {
            # XOR-encoded with the run key (.x) so the host's antivirus leaves the results alone.
            $saved = ("{0:D3}_{1}.bin{2}" -f $n, ([System.IO.Path]::GetFileName($r.Path) -replace '[^\w\.-]', '_'), $(if ($key) { ".x" } else { "" }))
            try {
                $bytes = [System.IO.File]::ReadAllBytes($r.Path)
                if ($key) { [SbxXor]::Apply($bytes, $key) }
                [System.IO.File]::WriteAllBytes((Join-Path $dropDir $saved), $bytes)
                $bytes = $null; $budget -= $r.Size; $n++
            } catch { $saved = "" }
        }
        [void]$dropRows.Add([pscustomobject]@{ Path = $r.Path; Status = $st; Size = $r.Size; SHA256 = $hash; IsPE = $isPe; Saved = $saved })
    }
    $dropRows | Export-Csv -NoTypeInformation -Encoding UTF8 (Join-Path $out "dropped.csv")
    Log "dropped/modified files: $($dropRows.Count) (copied $n)"

    # 6. PML -> CSV (default columns)
    if ($procmon -and (Test-Path $pml)) {
        $csv = Join-Path $out "procmon.csv"
        Start-Process -FilePath $procmon -ArgumentList "/AcceptEula /Quiet /Minimized /OpenLog `"$pml`" /SaveAs `"$csv`"" -Wait | Out-Null
        if (-not (Test-Path $csv)) { Fail "Procmon CSV export failed" }
    }
} catch {
    $status = "error"
    Fail "fatal: $_"
} finally {
    $meta.errors = @($errors)
    $meta | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $out "meta.json") -Encoding UTF8
    Log "packing results"
    try {
        Compress-Archive -Path (Join-Path $out "*") -DestinationPath (Join-Path $WorkDir "out.zip") -CompressionLevel Fastest -Force
    } catch {
        $status = "error"
        Add-Content -Path $logFile -Value "zip failed: $_"
    }
    Set-Content -Path $doneFlag -Value $status -Encoding ASCII
}
