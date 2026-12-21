# 🔍 LogLens by ZynSpectra

**Windows Security event log triage in your browser.** Load your own logs, and LogLens connects related events and explains what deserves a closer look.

![LogLens start screen](docs/screenshot-home.png)

## Features
- Rule-based findings in plain English, with a benign explanation and next steps
- Live monitoring through a PowerShell script
- Dashboard, timeline, search, filters and CSV export
- Adjustable failed-logon threshold and time window
- No installation, no uploads, no tracking

## Quick start
1. Click **Code → Download ZIP** on this page and extract it.
2. Open `index.html` in Chrome or Edge.
3. Load a CSV export, or use live mode below.

### Live mode
1. Open PowerShell **as Administrator** in the project folder.
2. Run `powershell -ExecutionPolicy Bypass -File .\live.ps1` and wait for `Updated`.
3. In LogLens, click **Watch a live file** and select `live-events.csv`.
4. Press `Ctrl+C` in PowerShell to stop.

### One-time export
```powershell
Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4624,4625,4688,4698,4719,4720,4724,4726,4728,4732,4740,1102 } -MaxEvents 5000 |
  Select-Object @{n='TimeCreated';e={$_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')}}, Id, MachineName, Message |
  Export-Csv "$env:USERPROFILE\Desktop\security-events.csv" -NoTypeInformation -Encoding UTF8
```

## Supported events
| Event ID | Meaning |
|---|---|
| 4624 / 4625 | Successful / failed logon |
| 4688 | Process created |
| 4698 | Scheduled task created |
| 4719 | Audit policy changed |
| 4720 / 4726 | Account created / deleted |
| 4724 | Password reset attempted |
| 4728 / 4732 | Member added to a security group |
| 4740 | Account locked out |
| 1102 | Audit log cleared |
| 4104 | PowerShell script block (PowerShell log) |
| 7045 | Service installed (System log) |

## What it detects
- Repeated failed logons, and failures followed by a success
- Password spraying
- A new account being given extra group membership
- Cleared audit logs and other administrative activity

## Privacy
Analysis happens locally. A Content Security Policy blocks the page from making network requests. Log files can contain usernames and IP addresses, so `.gitignore` excludes CSV and EVTX files. Blur these details in screenshots.

## Limitations
- Findings are reasons to investigate, not proof of an attack.
- Not a replacement for a SIEM or EDR.
- Raw `.evtx` files are not supported.
- Message field extraction expects English Windows logs.
- Events only appear if your audit policy records them.

## Responsible use
Only analyse systems you own or are authorised to investigate.

## Author
Created and owned by **ZynSpectra**.
