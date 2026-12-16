# SOC Analyst Portfolio

Timed alert triage, multi-event log correlation, tuned detection rules, and plain-English risk briefs built on Windows with Event Viewer, Splunk, CCNA (200-301), and CompTIA Security+ (SY0-701) coursework foundations.

## Triage Tracker

| # | Date | Alert Type | Time | Verdict | Ticket |
|---|------|------------|------|---------|--------|
| 01 | 2026-12-12 | Privileged Service Logon (`4624` / `4672`) | 15m | False Positive | [TICKET-001](tickets/TICKET-001.md) |
| 02 | 2026-12-12 | Local Interactive Failed Logon (`4625`) | 12m | False Positive | [TICKET-002](tickets/TICKET-002.md) |
| 03 | 2026-12-12 to 2026-12-13| RDP Brute Force and Lateral Movement (`Simulated Lab`) | 35m | True Positive | [TICKET-003](tickets/TICKET-002.md) |
| 04 | 2026-12-15 | Spoofed Vendor Phish & Proxy Click (`SPF`/`DKIM`/`DMARC`) | 12m | True Positive | [TICKET-004](tickets/TICKET-004.md) |
| 05 | 2026-12-15 | Macro PowerShell & Scheduled Task (`Sysmon 1/3` + `4698`) | 16m | True Positive | [TICKET-005](tickets/TICKET-005.md) |
| 06 | 2026-12-16 | Linux SSH Brute Force & Sudo Backdoor (`auth.log` + Splunk) | 18m | True Positive | [TICKET-006](tickets/TICKET-006.md) |
