# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
#
# The read-only part of `prohori checkup` that needs PowerShell (step 47, ADR-0071).
# It only reads: Defender, firewall profiles, Device Guard, the TPM, drive encryption,
# Windows Update history and two optional features. It prints one JSON object; a section
# that fails is {"__error": "needs_admin" | "missing" | "failed", "detail": "..."}.
# Prohori runs it with -EncodedCommand, so no script file and no execution policy is involved.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$out = [ordered]@{}
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$admin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$out['elevated'] = $admin

function Read-Section([string]$name, [scriptblock]$body) {
    try {
        $out[$name] = & $body
    } catch {
        $e = $_.Exception
        $text = ("$($e.Message)" -replace '\s+', ' ').Trim()
        if ($text.Length -gt 200) { $text = $text.Substring(0, 200) }
        $id = "$($_.FullyQualifiedErrorId)"
        $kind = 'failed'
        if ($e -is [UnauthorizedAccessException] -or $e.HResult -eq -2147024891 -or
            $id -match 'AccessDenied|UnauthorizedAccess' -or $text -match 'Access (is )?denied') {
            $kind = 'needs_admin'
        } elseif ($e -is [Management.Automation.CommandNotFoundException] -or
                  $id -match 'CommandNotFound|InvalidNamespace|InvalidClass') {
            $kind = 'missing'
        }
        $out[$name] = @{ '__error' = $kind; 'detail' = $text }
    }
}

Read-Section 'defender.status' {
    $s = Get-MpComputerStatus
    @{
        AMServiceEnabled = [bool]$s.AMServiceEnabled
        AntivirusEnabled = [bool]$s.AntivirusEnabled
        RealTimeProtectionEnabled = [bool]$s.RealTimeProtectionEnabled
        IsTamperProtected = [bool]$s.IsTamperProtected
        AntivirusSignatureAge = [int]$s.AntivirusSignatureAge
        AMRunningMode = "$($s.AMRunningMode)"
    }
}

Read-Section 'defender.prefs' {
    $p = Get-MpPreference
    $ids = @()
    $actions = @()
    if ($p.AttackSurfaceReductionRules_Ids) { $ids = @($p.AttackSurfaceReductionRules_Ids | ForEach-Object { "$_" }) }
    if ($p.AttackSurfaceReductionRules_Actions) { $actions = @($p.AttackSurfaceReductionRules_Actions | ForEach-Object { [int]$_ }) }
    @{
        MAPSReporting = [int]$p.MAPSReporting
        PUAProtection = [int]$p.PUAProtection
        EnableControlledFolderAccess = [int]$p.EnableControlledFolderAccess
        EnableNetworkProtection = [int]$p.EnableNetworkProtection
        AttackSurfaceReductionRules_Ids = $ids
        AttackSurfaceReductionRules_Actions = $actions
    }
}

Read-Section 'defender.folders' {
    $p = Get-MpPreference
    $apps = @($p.ControlledFolderAccessAllowedApplications | Where-Object { $_ } | ForEach-Object { "$_" })
    if ($apps -match 'administrator') { throw [UnauthorizedAccessException]::new('needs administrator') }
    @{
        allowed = @($apps | Select-Object -First 200)
        folders = @($p.ControlledFolderAccessProtectedFolders | Where-Object { $_ } | ForEach-Object { "$_" })
    }
}

Read-Section 'av.products' {
    @{ names = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct |
        ForEach-Object { "$($_.displayName)" }) }
}

Read-Section 'firewall' {
    @{ profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {
        @{ Name = "$($_.Name)"; Enabled = "$($_.Enabled)"; LogBlocked = "$($_.LogBlocked)" }
    }) }
}

Read-Section 'deviceguard' {
    $g = Get-CimInstance -Namespace 'root/Microsoft/Windows/DeviceGuard' -ClassName Win32_DeviceGuard
    @{
        SecurityServicesConfigured = @($g.SecurityServicesConfigured | ForEach-Object { [int]$_ })
        SecurityServicesRunning = @($g.SecurityServicesRunning | ForEach-Object { [int]$_ })
        VirtualizationBasedSecurityStatus = [int]$g.VirtualizationBasedSecurityStatus
    }
}

Read-Section 'tpm' {
    $chips = @(Get-CimInstance -ClassName Win32_PnPEntity -Filter "PNPClass='SecurityDevices'" |
        Where-Object { "$($_.Name)" -match 'Trusted Platform Module' })
    $tpm = @{ present = ($chips.Count -gt 0); ready = $null; version = $null }
    if ($chips.Count -gt 0 -and "$($chips[0].Name)" -match '(\d\.\d)') { $tpm.version = $Matches[1] }
    if ($admin) {
        $g = Get-Tpm
        $tpm.present = [bool]$g.TpmPresent
        $tpm.ready = [bool]$g.TpmReady
    }
    $tpm
}

Read-Section 'bitlocker' {
    $drive = $env:SystemDrive
    if ($admin -and (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)) {
        $v = Get-BitLockerVolume -MountPoint $drive
        $state = switch ("$($v.VolumeStatus)") {
            'FullyEncrypted' { if ("$($v.ProtectionStatus)" -eq 'On') { 'on' } else { 'suspended' } }
            'EncryptionInProgress' { 'encrypting' }
            'DecryptionInProgress' { 'decrypting' }
            'FullyDecrypted' { 'off' }
            default { $null }
        }
        @{ protection = $state; source = 'bitlocker'; detail = "$($v.VolumeStatus) $($v.ProtectionStatus)" }
    } else {
        $shell = New-Object -ComObject Shell.Application
        $code = $shell.NameSpace(17).ParseName("$drive\").ExtendedProperty('System.Volume.BitLockerProtection')
        $state = switch ($code) { 1 { 'on' } 2 { 'off' } 3 { 'encrypting' } 4 { 'decrypting' } 5 { 'suspended' } 6 { 'on' } default { $null } }
        @{ protection = $state; source = 'shell'; detail = "$code" }
    }
}

Read-Section 'update' {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $count = $searcher.GetTotalHistoryCount()
    $last = $null
    if ($count -gt 0) {
        foreach ($entry in $searcher.QueryHistory(0, [Math]::Min($count, 200))) {
            # Installs that succeeded, of Windows' own security or cumulative updates only:
            # Defender's definitions also come through Windows Update, several times a day.
            if ($entry.Operation -eq 1 -and $entry.ResultCode -in 2, 3 -and
                "$($entry.Title)" -match 'Cumulative Update|Security Update|Quality Update') {
                if ($null -eq $last -or $entry.Date -gt $last) { $last = $entry.Date }
            }
        }
    }
    $when = $null
    if ($null -ne $last) { $when = $last.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    @{ last = $when; entries = $count }
}

if ($admin) {
    Read-Section 'features' {
        $found = @{}
        foreach ($name in 'SMB1Protocol', 'MicrosoftWindowsPowerShellV2Root') {
            try { $found[$name] = "$((Get-WindowsOptionalFeature -Online -FeatureName $name).State)" } catch { }
        }
        $found
    }
}

$out | ConvertTo-Json -Depth 6 -Compress
