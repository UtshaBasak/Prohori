# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
<#
.SYNOPSIS
    Undo what Prohori did on this PC, without Prohori and without Python.

.DESCRIPTION
    Run it in an administrator PowerShell when Prohori cannot run or you want everything it did
    undone at once (safety rule R4). It needs nothing but Windows PowerShell 5.1.

    Always done (safe whatever the journal says):
      1. Removes every firewall rule in the group "Prohori" (blocks and network isolation).
      2. Resumes the processes Prohori suspended, if the same process is still running (its
         start time must match the journal).
      3. Puts back the priority of processes Prohori lowered, on the same condition.

    Only with a switch, because they write what the journal says to the registry or the disk,
    and this script cannot check the journal's signatures the way Prohori does:
      -RestoreRegistry   puts back the start-up values, services and tasks Prohori switched off
                         (only where nothing else was set since).
      -RestoreFiles      moves quarantined files back to their original path (only if that path
                         is free and the file is unchanged).
    Without them it prints what it would restore. Check that list before using them.

    Use -DryRun to see everything it would do without changing anything.

    Afterwards the audit log still lists the actions as in effect; undoing them again later
    changes nothing.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File prohori-recover.ps1 -DryRun
#>
[CmdletBinding()]
param(
    [string]$AuditDir = (Join-Path $env:ProgramData 'Prohori\audit'),
    [string]$QuarantineDir = (Join-Path $env:ProgramData 'Prohori\quarantine'),
    [switch]$RestoreRegistry,
    [switch]$RestoreFiles,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$Group = 'Prohori'
$Everyone = '*S-1-1-0'
$script:Failures = 0

function Write-Step([string]$Text) { Write-Host "== $Text" }
function Write-Done([string]$Text) { Write-Host "   OK    $Text" }
function Write-Skip([string]$Text) { Write-Host "   SKIP  $Text" }
function Write-Fail([string]$Text) {
    Write-Host "   FAIL  $Text"
    $script:Failures += 1
}

$principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $DryRun) {
    Write-Host 'Run this in an administrator PowerShell (or add -DryRun to only look).'
    exit 2
}
if ($DryRun) { Write-Host 'Dry run: nothing will be changed.' }

# ------------------------------------------------------------------ the journal

function Read-Journal([string]$Folder) {
    # Replays the action and undo records of the audit log; returns the actions still in effect.
    $intents = [ordered]@{}
    $state = @{}
    if (-not (Test-Path -LiteralPath $Folder)) {
        Write-Skip "no audit folder at $Folder; only the firewall group can be cleared"
        return @()
    }
    $files = @(Get-ChildItem -LiteralPath $Folder -Filter 'audit-*.jsonl' | Sort-Object Name)
    $current = Join-Path $Folder 'audit.jsonl'
    if (Test-Path -LiteralPath $current) { $files += Get-Item -LiteralPath $current }
    foreach ($file in $files) {
        foreach ($line in [IO.File]::ReadLines($file.FullName)) {
            if (-not $line) { continue }
            try { $record = $line | ConvertFrom-Json } catch { continue }
            $data = $record.data
            if ($null -eq $data -or $null -eq $data.id) { continue }
            $id = [string]$data.id
            if ($record.kind -eq 'action') {
                switch ($data.phase) {
                    'intent' { $intents[$id] = $data; $state[$id] = 'pending' }
                    'done' { $state[$id] = 'active' }
                    'failed' {
                        if ($data.cleanup -eq 'failed') { $state[$id] = 'pending' }
                        else { $state[$id] = 'failed' }
                    }
                }
            } elseif ($record.kind -eq 'undo' -and $data.phase -eq 'done') {
                $state[$id] = 'undone'
            }
        }
    }
    $inEffect = @()
    foreach ($id in $intents.Keys) {
        $intent = $intents[$id]
        if ($state[$id] -in @('active', 'pending') -and $null -ne $intent.undo) {
            $inEffect += $intent
        }
    }
    return $inEffect
}

function Test-BehindLink([string]$Path) {
    # Whether a folder on the way to $Path is a junction or link: a file moved there with
    # administrator rights would land somewhere else.
    $folder = Split-Path -Parent $Path
    while ($folder) {
        $item = Get-Item -LiteralPath $folder -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $true }
        $folder = Split-Path -Parent $folder
    }
    return $false
}

function Get-SameProcess($Undo) {
    # The process the journal names, if it is still the same one (same start time).
    $process = Get-Process -Id ([int]$Undo.pid) -ErrorAction SilentlyContinue
    if ($null -eq $process) { return $null }
    try {
        $expected = [datetime]::Parse([string]$Undo.started).ToUniversalTime()
        $actual = $process.StartTime.ToUniversalTime()
    } catch { return $null }
    if ([math]::Abs(($actual - $expected).TotalMilliseconds) -gt 10) { return $null }
    return $process
}

function ConvertTo-RegistryPath([string]$Path) {
    $map = [ordered]@{
        '\REGISTRY\MACHINE\' = 'HKEY_LOCAL_MACHINE\'
        '\REGISTRY\USER\' = 'HKEY_USERS\'
        'HKEY_LOCAL_MACHINE\' = 'HKEY_LOCAL_MACHINE\'
        'HKEY_CURRENT_USER\' = 'HKEY_CURRENT_USER\'
        'HKEY_USERS\' = 'HKEY_USERS\'
        'HKLM\' = 'HKEY_LOCAL_MACHINE\'
        'HKCU\' = 'HKEY_CURRENT_USER\'
        'HKU\' = 'HKEY_USERS\'
    }
    foreach ($prefix in $map.Keys) {
        if ($Path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
            return 'Registry::' + $map[$prefix] + $Path.Substring($prefix.Length)
        }
    }
    return $null
}

$actions = @(Read-Journal $AuditDir)

# ------------------------------------------------------------------ 1. firewall

Write-Step "Firewall rules in the group '$Group'"
$rules = @(Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue)
if ($rules.Count -eq 0) {
    Write-Skip 'none'
} elseif ($DryRun) {
    foreach ($rule in $rules) { Write-Done "would remove $($rule.Name)" }
} else {
    try {
        Remove-NetFirewallRule -Group $Group
        Write-Done "removed $($rules.Count) rule(s)"
    } catch { Write-Fail "could not remove them: $($_.Exception.Message)" }
}

# ------------------------------------------------------------------ 2 and 3. processes

Write-Step 'Suspended processes and lowered priorities'
$resumeType = $null
$touched = 0
# A frozen agent tree (resume_tree) is undone process by process.
$items = @(foreach ($action in $actions) {
    $undo = $action.undo
    if ($undo.kind -eq 'resume' -or $undo.kind -eq 'priority') {
        [pscustomobject]@{ id = $action.id; undo = $undo }
    } elseif ($undo.kind -eq 'resume_tree') {
        $members = @($undo.processes)
        if ($undo.list -and (Test-Path -LiteralPath ([string]$undo.list))) {
            try {
                $listed = Get-Content -LiteralPath ([string]$undo.list) -Raw | ConvertFrom-Json
                $members += @($listed.processes)
            } catch { Write-Fail "$($action.id): $($undo.list) cannot be read" }
        }
        foreach ($member in $members) {
            [pscustomobject]@{
                id = $action.id
                undo = [pscustomobject]@{ kind = 'resume'; pid = $member.pid; started = $member.started }
            }
        }
    }
})
foreach ($action in $items) {
    $undo = $action.undo
    $touched += 1
    $process = Get-SameProcess $undo
    if ($null -eq $process) {
        Write-Skip "$($action.id): process $($undo.pid) is not running any more"
        continue
    }
    $name = "$($action.id): $($process.ProcessName) ($($process.Id))"
    if ($DryRun) {
        Write-Done "would undo $($undo.kind) for $name"
        continue
    }
    try {
        if ($undo.kind -eq 'resume') {
            if ($null -eq $resumeType) {
                $resumeType = Add-Type -Namespace ProhoriRecover -Name Native -PassThru `
                    -MemberDefinition '[DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr handle);'
            }
            $status = $resumeType::NtResumeProcess($process.Handle)
            if ($status -ne 0) { throw "NtResumeProcess returned $status" }
            Write-Done "resumed $name"
        } else {
            $classes = @{
                idle = 'Idle'; below_normal = 'BelowNormal'; normal = 'Normal'
                above_normal = 'AboveNormal'; high = 'High'
            }
            $process.PriorityClass = $classes[[string]$undo.priority]
            Write-Done "priority of $name back to $($undo.priority)"
        }
    } catch { Write-Fail "${name}: $($_.Exception.Message)" }
}
if ($touched -eq 0) { Write-Skip 'none in the journal' }

# ------------------------------------------------------------------ 4. Run values

Write-Step 'Start-up (Run) values Prohori removed'
$registryActions = @($actions | Where-Object { $_.undo.kind -eq 'registry' })
if ($registryActions.Count -eq 0) { Write-Skip 'none in the journal' }
foreach ($action in $registryActions) {
    $path = [string]$action.undo.path
    $data = [string]$action.undo.data
    $slash = $path.LastIndexOf('\')
    $key = ConvertTo-RegistryPath $path.Substring(0, [math]::Max($slash, 0))
    $valueName = $path.Substring($slash + 1)
    if ($null -eq $key -or $slash -lt 0) {
        Write-Skip "$($action.id): $path is not a registry path this script handles"
        continue
    }
    $now = (Get-ItemProperty -LiteralPath $key -Name $valueName -ErrorAction SilentlyContinue)
    # Where Prohori put Windows' own value in place, that one may be there.
    $ours = $null -ne $now -and $null -ne $action.undo.now -and
        ([string]$now.$valueName) -eq ([string]$action.undo.now.data)
    if ($null -ne $now -and -not $ours) {
        Write-Skip "$($action.id): $path is set again; left as it is"
        continue
    }
    if (-not $RestoreRegistry -or $DryRun) {
        Write-Done "would restore $path = $data   (add -RestoreRegistry to do it)"
        continue
    }
    try {
        if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
        $types = @{ '2' = 'ExpandString'; '4' = 'DWord' }
        $type = $types[[string]$action.undo.type]
        if (-not $type) { $type = 'String' }
        New-ItemProperty -LiteralPath $key -Name $valueName -Value $data -PropertyType $type -Force | Out-Null
        Write-Done "restored $path"
    } catch { Write-Fail "${path}: $($_.Exception.Message)" }
}

# ------------------------------------------------------------------ 5. services and tasks

Write-Step 'Services and scheduled tasks Prohori switched off'
$switched = @($actions | Where-Object { $_.undo.kind -eq 'service' -or $_.undo.kind -eq 'task' })
if ($switched.Count -eq 0) { Write-Skip 'none in the journal' }
foreach ($action in $switched) {
    $undo = $action.undo
    $what = "$($action.id): $($undo.kind) $($undo.name)"
    if (-not $RestoreRegistry -or $DryRun) {
        Write-Done "would switch on $what   (add -RestoreRegistry to do it)"
        continue
    }
    try {
        if ($undo.kind -eq 'service') {
            $types = @{ '2' = 'Automatic'; '3' = 'Manual' }
            $type = $types[[string]$undo.start]
            if (-not $type) { throw "start type $($undo.start) is not one this script sets" }
            Set-Service -Name ([string]$undo.name) -StartupType $type
        } else {
            $path = [string]$undo.name
            $cut = $path.LastIndexOf('\') + 1
            Enable-ScheduledTask -TaskPath $path.Substring(0, $cut) -TaskName $path.Substring($cut) | Out-Null
        }
        Write-Done "switched on $what"
    } catch { Write-Fail "${what}: $($_.Exception.Message)" }
}

# ------------------------------------------------------------------ 6. quarantine

Write-Step "Quarantined files in $QuarantineDir"
$records = @()
if (Test-Path -LiteralPath $QuarantineDir) {
    $records = @(Get-ChildItem -LiteralPath $QuarantineDir -Filter 'record.json' -Recurse)
}
$waiting = 0
foreach ($file in $records) {
    try { $record = Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json } catch {
        Write-Fail "$($file.FullName) cannot be read"
        continue
    }
    if ($null -ne $record.restored) { continue }
    $waiting += 1
    $original = [string]$record.original
    $stored = [string]$record.quarantined
    if (-not (Test-Path -LiteralPath $stored)) {
        Write-Skip "$original : the quarantined copy is missing"
        continue
    }
    if (Test-Path -LiteralPath $original) {
        Write-Skip "$original : that path is taken again; move the file there yourself"
        continue
    }
    $hash = (Get-FileHash -LiteralPath $stored -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($hash -ne [string]$record.sha256) {
        Write-Skip "$original : the quarantined file changed; left in quarantine"
        continue
    }
    if (-not $RestoreFiles -or $DryRun) {
        Write-Done "would restore $original   (add -RestoreFiles to do it)"
        continue
    }
    if (Test-BehindLink $original) {
        Write-Fail "$original : a folder on the way there is a link now; left in quarantine"
        continue
    }
    try {
        & icacls.exe $stored /remove:d $Everyone | Out-Null
        $parent = Split-Path -Parent $original
        if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent | Out-Null }
        Move-Item -LiteralPath $stored -Destination $original
        Write-Done "restored $original"
    } catch { Write-Fail "${original}: $($_.Exception.Message)" }
}
if ($waiting -eq 0) { Write-Skip 'nothing in quarantine' }

Write-Host ''
if ($script:Failures -gt 0) {
    Write-Host "$($script:Failures) step(s) failed; see above."
    exit 1
}
Write-Host 'Done.'
exit 0
