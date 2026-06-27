# Steam CEF Debug Flag Detector

`Detect-SteamCefDebug.ps1` is a read-only PowerShell triage script for finding indicators that Steam may be launched with the `-cef-enable-debugging` option. That launch option enables Chromium Embedded Framework debugging for Steam's browser components, and unexpected use of it can be a warning sign of local malware activity, Steam account hijacking tooling, or other attempts to inject into or manipulate the Steam browser session.

The script is intended for quick incident-response checks on Windows systems where Counter-Strike 2, Steam, or Steam account compromise is suspected.

## What It Checks

The detector looks for `-cef-enable-debugging` in several places attackers or unwanted software may use to launch Steam:

- Running `steam.exe` process command lines through `Win32_Process`
- `HKCU:\Software\Valve\Steam\SteamExe`
- User and machine Run keys:
  - `HKCU:\Software\Microsoft\Windows\CurrentVersion\Run`
  - `HKLM:\Software\Microsoft\Windows\CurrentVersion\Run`
- Steam shortcuts in common Desktop, Start Menu, pinned taskbar, Steam install, local app data, ProgramData, and OneDrive Desktop locations

It does not modify registry values, shortcuts, processes, or files.

## Why This Matters

Steam's browser and embedded web views are commonly involved in account authentication, market activity, trade flows, and community pages. If an unknown program forces Steam to start with CEF debugging enabled, that may expose a debugging interface that can be abused by malware to inspect, automate, or manipulate browser content.

A detection is not proof by itself that a system is infected. Some developers, researchers, or troubleshooting workflows may intentionally use CEF debugging. Treat unexpected findings as suspicious and investigate the surrounding system state.

## Requirements

- Windows PowerShell 5.1 or newer
- Windows host with Steam installed or suspected Steam artifacts
- Permission to read process command lines, current-user registry keys, machine Run keys, and shortcut locations

Administrator rights are not required for all checks, but running an elevated shell may improve visibility into machine-wide registry values and processes owned by other users.

## Usage

Run from PowerShell:

```powershell
.\Detect-SteamCefDebug.ps1
```

Emit the normal colorized report plus a compact JSON summary:

```powershell
.\Detect-SteamCefDebug.ps1 -Json
```

Skip recursive shortcut scanning when you only need process and registry checks:

```powershell
.\Detect-SteamCefDebug.ps1 -SkipShortcutScan
```

Combine both options:

```powershell
.\Detect-SteamCefDebug.ps1 -SkipShortcutScan -Json
```

If script execution is blocked by local policy, run it from a trusted location with an appropriate execution policy for the current process:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Detect-SteamCefDebug.ps1
```

## Output Levels

- `OK`: No debug flag was found in the inspected item
- `INFO`: Context such as command lines, paths, targets, or arguments
- `WARN`: Suspicious dormant launch point found, or an optional check was skipped or unavailable
- `ALERT`: Active running Steam process was found with `-cef-enable-debugging`
- `ERROR`: The script could not inspect an item

## Exit Codes

- `0`: No active or suspicious CEF debugging launch indicators found
- `1`: One or more dormant launch points contain `-cef-enable-debugging`
- `2`: One or more running `steam.exe` processes include `-cef-enable-debugging`

These exit codes make the script usable in triage automation, endpoint collection workflows, or scheduled checks.

## Suggested Response to Findings

If the flag appears and you did not intentionally configure it:

1. Disconnect the system from sensitive Steam account activity until reviewed.
2. Capture the script output, including JSON when possible.
3. Inspect the detected shortcut, registry value, or running process command line.
4. Check Steam login history, active sessions, trade confirmations, and recent marketplace activity.
5. Review startup entries, scheduled tasks, browser extensions, downloaded executables, and recent persistence locations.
6. Run trusted endpoint protection or offline malware scanning.
7. Rotate Steam credentials and revoke active sessions from a clean device if compromise is suspected.

Do not delete evidence immediately if the system is part of a formal investigation.

## Limitations

- The script only detects the presence of the `-cef-enable-debugging` launch option in the locations it inspects.
- It does not prove malware infection, identify the process that created a launch point, or remove persistence.
- Shortcut scanning is limited to common locations and can miss custom launchers or unusual paths.
- Some process command lines or machine-level registry values may require elevation to inspect reliably.
- Attackers may use other Steam, browser, proxy, credential theft, or injection techniques that do not rely on this flag.

## Safety

This script is defensive and read-only. It is designed to help users, administrators, and responders identify suspicious Steam launch configuration that may be associated with CS2 or Steam account hijacking malware.