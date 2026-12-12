# TICKET-001: Privileged Service Logon Check (Event IDs 4624 / 4672)

- **Date:** 2026-12-12
- **Timer Limit:** 35m
- **Time Spent:** 15m
- **Verdict:** False Positive (Benign OS Service Activity)

## Manager Brief
A privileged logon alert (`4672`) paired with a successful logon (`4624`) on `HOST-WIN11` was reviewed across 764 filtered Security log events from the past 7 days. The `4624` event (`EventRecordID: 1665167`) was initiated locally by `C:\Windows\System32\services.exe` (`Logon Type: 5`) under `NT AUTHORITY\SYSTEM` (`0x3e7`) with no source IP address, confirming routine Windows service activity and zero business impact. Priority is low and no account lockout or containment is required.

## Evidence & Network Path
- **Host:** `HOST-WIN11` (`WORKGROUP`)
- **Timestamp:** `2026-12-12 16:46:36` PST (`2026-12-12T08:46:36.6563986Z` UTC)
- **Event Record ID (`4624`):** `1665167`
- **Subject / Target Account:** `HOST-WIN11$` -> `NT AUTHORITY\SYSTEM` (`S-1-5-18`)
- **Target Logon ID (Correlation Key):** `0x3e7`
- **Logon Type:** `5` (Service) | **Elevated Token:** `Yes`
- **Caller Process:** `C:\Windows\System32\services.exe` (`Process ID: 0x54c`)
- **Auth Package / Logon Process:** `Negotiate` / `Advapi`
- **Source Network Address / Port:** `-` / `-` (local, non-network)

## Verdict & What Went Wrong
- **Determination:** False Positive — legitimate local service logon under `0x3e7`.
- **Missing Logs / Dead Ends / Call Made:** Filtering `4624`, `4625`, and `4672` together surfaced 764 routine OS events, and the copied `4624` entry (`16:46:36` PST) was from an earlier service start than the `17:55:44` PST `4672` row; matched both via `TargetLogonId=0x3e7` and verified `C:\Windows\System32\services.exe` as the parent process.
- **Security+ Concept Refreshed (SY0-701):** Least Privilege & Log Correlation — `S-1-5-18` (`0x3e7`) legitimately spawns elevated Type `5` service sessions via `services.exe`, whereas `4672` after a network logon (`Logon Type: 3` or `10`) or repeated `4625` failures warrants escalation.

## Escalation & Next Steps
- **Containment Action:** None (closing ticket to avoid disrupting Windows services).
- **Detection Rule Idea (`rules/`):** Filter out `TargetLogonId=0x3e7`, `LogonType=5`, and `ProcessName="C:\Windows\System32\services.exe"` when alerting on `4624` + `4672` pairs.
- **Handoff Note:** Closed as benign OS baseline; escalate only if `4672` pairs with a non-system user account, an unexpected parent process, or a remote source IP.
