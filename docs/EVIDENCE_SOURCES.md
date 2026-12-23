# Evidence sources

Marked reads Windows Event Log channels through the native Evt* API (`wevtapi`, via pywin32), one
registry key and the dates Windows keeps for the USB drives in it. It never changes audit policy, installs software, or writes to any log.

## How each schema was verified

| Verification | Events |
|---|---|
| Field names checked against Microsoft Learn (archived Windows 10 auditing pages) | Security 4624, 4625, 4688 |
| XML inspected on a real Windows 11 machine (build 26100) during development | System 12, 13, 41, 42, 107, 506, 507, 1074, 6008, 7001, 7002, 7045; LSM 21, 23, 24, 25; Kernel-PnP 400, 410, 420; Partition 1006 |
| Windows provider templates inspected on the verification PC | Security 4634, 4647, 4800, 4801, 1102; System 104; WLAN AutoConfig 8001, 8003. Template inspection validates field names. It does not exercise a permitted Security import. |
| Windows event templates and value maps read from the provider files (Windows 11 build 26300, Defender platform 4.18.26110) | Defender 1006, 1013, 1015, 1116 to 1119, 5000, 5001, 5007, 5010, 5012, 5013; App packages 400; Firewall 2003 to 2006, 2032, 2033, 2052, 2059, 2060, 2071, 2073, 2082, 2097, 2099; PowerShell 4104; MsiInstaller 1033, 1034 (message table) |
| Read on the same PC in memory, printing counts, field names and status numbers only | Defender 1013, 5007; MsiInstaller 1033, 1034; App packages 400; Firewall 2052, 2059, 2097, 2099; PowerShell 4104. Every record parsed. No detection, protection switch or firewall switch was in the log, so those rest on the templates and fixtures. |
| Fixture validation only on this PC | Sysmon 1, 3, 11, 22 |

The parser keeps every `EventData`/`UserData` field it finds, so a field-name mismatch shows up as
"not recorded" in the inspector. It does not produce a wrong value. The unverified rows should be
checked on a machine with Security auditing and Sysmon enabled before relying on them.

## Sources

| Source | Channel | Needs | Event IDs (provider) |
|---|---|---|---|
| Windows Security log | `Security` | Administrator, or membership of **Event Log Readers** | 4624, 4625, 4634, 4647, 4800, 4801, 4688 (Microsoft-Windows-Security-Auditing); 1102 (Microsoft-Windows-Eventlog) |
| Windows System log | `System` | Standard user | 7001, 7002 (Winlogon); 12, 13 (Kernel-General); 6005, 6006, 6008 (EventLog); 104 (Microsoft-Windows-Eventlog); 41, 42, 107, 506, 507 (Kernel-Power); 1 (Power-Troubleshooter); 1074 (User32); 7045 (Service Control Manager) |
| Local Session Manager | `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational` | Standard user | 21, 23, 24, 25 |
| Device configuration | `Microsoft-Windows-Kernel-PnP/Configuration` | Standard user | 400, 410, 420 (USB, USBSTOR and WPD device IDs only) |
| Storage partition | `Microsoft-Windows-Partition/Diagnostic` | Standard user | 1006 (bus types USB, SD, MMC only) |
| Microsoft Defender (optional) | `Microsoft-Windows-Windows Defender/Operational` | Standard user signed in at the computer | 1006, 1015, 1116, 1117, 1118, 1119 detections and actions; 5000, 5001, 5010, 5012 protection on or off; 5007 exclusions and protection switches only; 5013 Tamper Protection; 1013 detection history removed |
| Windows Installer (optional) | `Application` | Standard user | 1033 installed, 1034 removed (MsiInstaller) |
| App packages (optional) | `Microsoft-Windows-AppXDeploymentServer/Operational` | Standard user | 400, with its operation number |
| Windows Firewall (optional) | `Microsoft-Windows-Windows Firewall With Advanced Security/Firewall` | Standard user | Settings 2003, 2082; reset 2032, 2060; all rules deleted 2033, 2059; rules added 2004, 2071, 2097; changed 2005, 2073, 2099; deleted 2006, 2052 |
| PowerShell (optional) | `Microsoft-Windows-PowerShell/Operational` | Standard user, and the choice in Settings (off by default) | 4104 at warning level only |
| Wi-Fi (optional) | `Microsoft-Windows-WLAN-AutoConfig/Operational` | Readable channel and retained wireless activity | 8001 connection, 8003 disconnection |
| Sysmon (optional) | `Microsoft-Windows-Sysmon/Operational` | Sysmon installed; admin or Event Log Readers | 1, 3, 11, 22 |
| marked session observer | (marked's own) | marked running | WTS lock, unlock, logon, logoff, connect, disconnect notifications (1 to 8). About Marked itself: opened 101, quit 102, closed by Windows or an installer 103, Quit without verification 104, stopped without Quit 105, session tracking off 106 and on 107 |
| USB storage registry | `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR` | Standard user (read) | Not an event source. Lists devices Windows has recognised, with the first set-up, last arrival and last removal that `CM_Get_DevNode_PropertyW` gives a standard user |

### Audit policy

- **4800/4801 (lock/unlock)** need *Audit Other Logon/Logoff Events*. Windows does not enable it by default.
- **4688 (process creation)** needs *Audit Process Creation*. The command line field stays empty unless
  *Include command line in process creation events* is also enabled.
- When the Security log is readable but no 4800 or 4688 record has ever been collected, the
  investigation coverage says the policy is probably off.

### What is deliberately out of scope

- PnP records for internal (PCI, ROOT, USB root hub) devices. Windows re-enumerates them at every boot.
- Partition records for internal disks, for the same reason.
- Defender 5007 records about anything other than exclusions and protection switches. Defender writes thousands
  about its own updates.
- PowerShell 4104 records at the verbose level. They exist only when full script logging is on, and then they hold
  every prompt and module.
- Firewall settings that are not tied to a network type (2002, 2083) and app package steps other than add, remove, update, register, prepare,
  offer and clean up.

## Interpretation limits shown to the user

- Logon types 0, 4 and 5 and machine/service accounts are marked as *background*. Only logon types
  2, 7, 10, 11, 12 and 13 are treated as a person at the keyboard or over Remote Desktop.
- Device records shortly after a boot (default 3 minutes after Kernel-General 12) are reported as
  *startup enumeration*, not new connections.
- Kernel-PnP 420 means removal from the device configuration. It is not presented as a physical unplug.
- Partition 1006 with capacity 0 is described as "no capacity reported (media absent or device
  removed)". marked does not claim which of the two happened.
- The session observer records only what Windows delivered to marked while it ran. Investigations
  report how much of the period marked was running ("coverage heartbeat").
- Defender writes names such as *Quarantine* as codes (`%%809`). Marked decides by the number stored beside them.
- A Defender detection can be wrong and never shows whether the file ran first. A missing action record is reported as
  missing, not as an open threat.
- Real-time protection and the firewall can be turned off by another security product. Defender's record names nobody.
- Changes the firewall service makes by itself, app frameworks and changes made by a service account are *background*.
- A USB date is the first or the latest of its kind, never a list of connections. Starting Windows with the drive attached
  counts as an arrival, and a changed clock changes the dates.
- Event logs roll over. Coverage shows how far back each log currently reaches.

## Wi-Fi and live collection

Windows WLAN AutoConfig Operational events 8001 and 8003 record connection and disconnection. Both provider templates on the verification machine contain SSID and interface fields. A connection can happen automatically and does not establish internet use, a person at the keyboard or a visit to a website. Wi-Fi names in evidence can identify places.

While monitoring is active, Marked subscribes to supported records on readable channels. Notifications wake the existing cursor-based collector and nearby signals are combined. Periodic checks catch up after missing notifications or unavailable subscriptions. Pause and Stop release the subscriptions. A one-time administrator import does not grant these subscriptions access to Security.


## 0.1.6 source interpretation

Security 4616 and Kernel-General 1 record system-time changes. A clock adjustment or reboot can interrupt an inferred lock interval. New Marked session records carry tracking-span, boot and monotonic-time context when available. Pre-upgrade uptime spans remain visible as uncertain coverage. An explicit Windows log-clear record keeps its supporting event reference. A failed read or a reset of record numbering has a separate interpretation.

Chrome preview requires an owner-selected local History file with its profile closed. It can explain that a domain appears at a time in that file. Sync can bring visits from another device. A visit cannot identify the person at the keyboard. App-start counts count source records, and one process start may have multiple supporting records.
