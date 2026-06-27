<#
.SYNOPSIS
Detect Steam launches that include -cef-enable-debugging.

.DESCRIPTION
Performs read-only checks for the Steam CEF debugging launch flag in running
process command lines, Steam registry values, Run-key persistence values, and
Steam shortcuts. Output is intentionally verbose and color-coded so it can be
used interactively during incident response or triage.

.PARAMETER SkipShortcutScan
Skip recursive .lnk scans. Useful when you only want process and registry checks.

.PARAMETER Json
Also emit a compact JSON summary after the colored report.
#>

[CmdletBinding()]
param(
    [switch]$SkipShortcutScan,
    [switch]$Json
)

$ErrorActionPreference = 'SilentlyContinue'
$FlagPattern = '(?i)(^|\s)-cef-enable-debugging(\s|$)'

$script:Findings = [System.Collections.Generic.List[object]]::new()

function Write-ColorLine {
    param(
        [ValidateSet('INFO', 'OK', 'WARN', 'ALERT', 'ERROR')]
        [string]$Level,
        [string]$Message
    )

    $color = switch ($Level) {
        'INFO'  { 'Cyan' }
        'OK'    { 'Green' }
        'WARN'  { 'Yellow' }
        'ALERT' { 'Red' }
        'ERROR' { 'Magenta' }
    }

    Write-Host ('[{0,-5}] {1}' -f $Level, $Message) -ForegroundColor $color
}

function Add-Finding {
    param(
        [ValidateSet('process', 'registry', 'run-key', 'shortcut')]
        [string]$Category,
        [ValidateSet('clean', 'suspicious', 'active', 'error')]
        [string]$Status,
        [string]$Location,
        [string]$Value
    )

    $script:Findings.Add([pscustomobject]@{
        Category = $Category
        Status   = $Status
        Location = $Location
        Value    = $Value
    }) | Out-Null
}

function Test-CefDebugFlag {
    param([AllowNull()][string]$Value)
    return [bool]($Value -match $FlagPattern)
}

function Test-SteamProcessFlag {
    Write-ColorLine INFO 'Checking running steam.exe process command lines via Win32_Process'

    $processes = @(Get-CimInstance Win32_Process -Filter "Name = 'steam.exe'" -ErrorAction SilentlyContinue)
    if ($processes.Count -eq 0) {
        Write-ColorLine OK 'No running steam.exe process found'
        return
    }

    foreach ($process in $processes) {
        $commandLine = [string]$process.CommandLine
        $location = "PID $($process.ProcessId)"

        if (Test-CefDebugFlag $commandLine) {
            Write-ColorLine ALERT "Running Steam has -cef-enable-debugging ($location)"
            Write-ColorLine INFO "  CommandLine: $commandLine"
            Add-Finding process active $location $commandLine
        } else {
            Write-ColorLine OK "Running Steam does not include the debug flag ($location)"
            Write-ColorLine INFO "  CommandLine: $commandLine"
            Add-Finding process clean $location $commandLine
        }
    }
}

function Test-SteamRegistryFlag {
    $steamKey = 'HKCU:\Software\Valve\Steam'
    Write-ColorLine INFO "Checking Steam registry value: $steamKey\SteamExe"

    $steamExe = (Get-ItemProperty -Path $steamKey -Name SteamExe -ErrorAction SilentlyContinue).SteamExe
    if (-not $steamExe) {
        Write-ColorLine WARN 'SteamExe registry value was not found'
        return
    }

    if (Test-CefDebugFlag ([string]$steamExe)) {
        Write-ColorLine WARN 'SteamExe registry value contains -cef-enable-debugging'
        Write-ColorLine INFO "  SteamExe: $steamExe"
        Add-Finding registry suspicious "$steamKey\SteamExe" ([string]$steamExe)
    } else {
        Write-ColorLine OK 'SteamExe registry value does not contain the debug flag'
        Write-ColorLine INFO "  SteamExe: $steamExe"
        Add-Finding registry clean "$steamKey\SteamExe" ([string]$steamExe)
    }
}

function Test-RunKeyFlags {
    $runKeys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'
    )

    foreach ($runKey in $runKeys) {
        Write-ColorLine INFO "Checking Run key: $runKey"
        $properties = Get-ItemProperty -Path $runKey -ErrorAction SilentlyContinue
        if (-not $properties) {
            Write-ColorLine WARN "Unable to read or missing Run key: $runKey"
            continue
        }

        $values = @($properties.PSObject.Properties | Where-Object {
            $_.Name -notmatch '^PS' -and [string]$_.Value -match 'steam\.exe|cef-enable-debugging'
        })

        if ($values.Count -eq 0) {
            Write-ColorLine OK "No Steam-related Run values found in $runKey"
            continue
        }

        foreach ($value in $values) {
            $data = [string]$value.Value
            $location = "$runKey\$($value.Name)"
            if (Test-CefDebugFlag $data) {
                Write-ColorLine WARN "Run value contains -cef-enable-debugging: $location"
                Write-ColorLine INFO "  Value: $data"
                Add-Finding run-key suspicious $location $data
            } else {
                Write-ColorLine OK "Steam-related Run value does not include debug flag: $location"
                Write-ColorLine INFO "  Value: $data"
                Add-Finding run-key clean $location $data
            }
        }
    }
}

function Get-ExistingShortcutRoots {
    $roots = @(
        [Environment]::GetFolderPath('Desktop'),
        [Environment]::GetFolderPath('CommonDesktopDirectory'),
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs",
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs",
        "$env:APPDATA\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar",
        "${env:ProgramFiles(x86)}\Steam",
        "$env:ProgramFiles\Steam",
        "$env:LOCALAPPDATA\Steam",
        "$env:ProgramData\Steam"
    )

    if ($env:OneDrive) {
        $roots += "$env:OneDrive\Desktop"
    }

    return @($roots | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique)
}

function Test-ShortcutFlags {
    if ($SkipShortcutScan) {
        Write-ColorLine WARN 'Shortcut scan skipped by parameter'
        return
    }

    Write-ColorLine INFO 'Checking Steam shortcuts for -cef-enable-debugging arguments'
    try {
        $shell = New-Object -ComObject WScript.Shell
    } catch {
        Write-ColorLine ERROR "Unable to create WScript.Shell COM object: $($_.Exception.Message)"
        Add-Finding shortcut error 'WScript.Shell' $_.Exception.Message
        return
    }

    $roots = @(Get-ExistingShortcutRoots)
    if ($roots.Count -eq 0) {
        Write-ColorLine WARN 'No shortcut root directories were available to scan'
        return
    }

    $steamShortcutsFound = 0
    foreach ($root in $roots) {
        Write-ColorLine INFO "Scanning shortcuts under: $root"
        $links = @(Get-ChildItem -Path $root -Filter '*.lnk' -Recurse -File -ErrorAction SilentlyContinue)
        if ($links.Count -eq 0) {
            Write-ColorLine OK "No .lnk files found under: $root"
            continue
        }

        foreach ($link in $links) {
            try {
                $shortcut = $shell.CreateShortcut($link.FullName)
                $target = [string]$shortcut.TargetPath
                $arguments = [string]$shortcut.Arguments
                if ($target -notmatch 'steam\.exe' -or $target -match 'steamwebhelper') {
                    continue
                }

                $steamShortcutsFound++
                $combined = "$target $arguments".Trim()
                if (Test-CefDebugFlag $arguments) {
                    Write-ColorLine WARN "Steam shortcut arguments contain -cef-enable-debugging: $($link.FullName)"
                    Write-ColorLine INFO "  Target: $target"
                    Write-ColorLine INFO "  Arguments: $arguments"
                    Add-Finding shortcut suspicious $link.FullName $combined
                } else {
                    Write-ColorLine OK "Steam shortcut does not include debug flag: $($link.FullName)"
                    Write-ColorLine INFO "  Target: $target"
                    Write-ColorLine INFO "  Arguments: $arguments"
                    Add-Finding shortcut clean $link.FullName $combined
                }
            } catch {
                Write-ColorLine ERROR "Unable to inspect shortcut: $($link.FullName) - $($_.Exception.Message)"
                Add-Finding shortcut error $link.FullName $_.Exception.Message
            }
        }
    }

    if ($steamShortcutsFound -eq 0) {
        Write-ColorLine OK 'No Steam shortcuts were found in scanned locations'
    }
}

Write-Host ''
Write-Host 'Steam CEF Debug Flag Detector' -ForegroundColor White
Write-Host '=============================' -ForegroundColor DarkGray
Write-ColorLine INFO "Looking for: -cef-enable-debugging"
Write-Host ''

Test-SteamProcessFlag
Write-Host ''
Test-SteamRegistryFlag
Write-Host ''
Test-RunKeyFlags
Write-Host ''
Test-ShortcutFlags
Write-Host ''

$activeCount = @($Findings | Where-Object { $_.Status -eq 'active' }).Count
$suspiciousCount = @($Findings | Where-Object { $_.Status -eq 'suspicious' }).Count
$errorCount = @($Findings | Where-Object { $_.Status -eq 'error' }).Count

Write-Host 'Summary' -ForegroundColor White
Write-Host '-------' -ForegroundColor DarkGray
Write-ColorLine INFO "Findings inspected: $($Findings.Count)"

if ($activeCount -gt 0) {
    Write-ColorLine ALERT "Active detection: $activeCount running Steam process(es) include -cef-enable-debugging"
} else {
    Write-ColorLine OK 'No running steam.exe process with -cef-enable-debugging was detected'
}

if ($suspiciousCount -gt 0) {
    Write-ColorLine WARN "Dormant launch-point detection: $suspiciousCount registry/shortcut value(s) include -cef-enable-debugging"
} else {
    Write-ColorLine OK 'No registry or shortcut launch points with -cef-enable-debugging were detected'
}

if ($errorCount -gt 0) {
    Write-ColorLine ERROR "Inspection errors: $errorCount item(s) could not be inspected"
}

if ($Json) {
    Write-Host ''
    [pscustomobject]@{
        ActiveSteamProcessesWithFlag = $activeCount
        SuspiciousLaunchPoints       = $suspiciousCount
        InspectionErrors             = $errorCount
        Findings                     = @($Findings)
    } | ConvertTo-Json -Depth 5
}

if ($activeCount -gt 0) { exit 2 }
if ($suspiciousCount -gt 0) { exit 1 }
exit 0