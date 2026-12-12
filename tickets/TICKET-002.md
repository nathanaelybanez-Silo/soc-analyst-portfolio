# TICKET-002: Local Interactive Failed Logon Triage (Event ID 4625)

- **Date:** 2026-12-12
- **Timer Limit:** 35m
- **Time Spent:** 12m
- **Verdict:** False Positive (Benign Local Password Typo)

## Manager Brief
Five failed logon events (`4625`) on `HOST-WIN11` were reviewed out of 26,790 Security log events from the past 7 days. The latest event (`EventRecordID: 1667825`, `20:59:01` PST) was an interactive keyboard logon (`Logon Type: 2`) from loopback `127.0.0.1` with `Sub Status: 0xC000006A` (bad password on a valid local account), spaced hours apart across the day rather than in a rapid brute-force burst. Business impact is none, priority is low, and no account lockout or firewall block is needed.

## Evidence & Network Path
- **Host:** `HOST-WIN11` (`WORKGROUP`)
- **Timestamp (Latest):** `2026-12-12 20:59:01` PST (`2026-12-12T12:59:01.0775838Z` UTC)
- **All 5 `4625` Timestamps (PST):** `05:38:08`, `13:11:04`, `13:11:09` (5-second retry), `18:29:09`, `20:59:01`
- **Event Record ID:** `1667825`
- **Target Account (Sanitized):** `HOST-WIN11\analyst.lab`
- **Logon Type:** `2` (Interactive — local console/unlock)
- **Status / Sub Status:** `0xC000006D` / `0xC000006A` (valid username, wrong password)
- **Caller Process:** `C:\Windows\System32\svchost.exe` (`Process ID: 0xc1c`) via `User32` / `Negotiate`
- **Source Network Address / Port:** `127.0.0.1` / `0` (local loopback, non-network)

## Verdict & What Went Wrong
- **Determination:** False Positive — isolated local wrong-password entries (including one 5-second human retry at `13:11:04` and `13:11:09` PST).
- **Missing Logs / Dead Ends / Call Made:** Initial summary text says `"Unknown user name or bad password"`, which looks ambiguous until checking `Sub Status: 0xC000006A` (confirming the account exists and only the password was mistyped); ruled out remote brute force via `Logon Type: 2`, `IpAddress: 127.0.0.1`, and low count (`5` events over 15+ hours).
- **Security+ & CCNA Concepts Refreshed:** `0xC000006A` vs. `0xC0000064` authentication failure codes (SY0-701), plus IPv4 loopback `127.0.0.1` (`127.0.0.0/8`, CCNA) staying strictly inside the host rather than crossing a NIC or firewall.

## Escalation & Next Steps
- **Containment Action:** None (blocking `127.0.0.1` or locking the local account would disrupt normal sign-in).
- **Detection Rule Idea (`rules/`):** Alert on `EventCode=4625` only when `count >= 10` within `5m` per source IP/user, prioritizing remote `LogonType` values (`3` network or `10` RDP) over `127.0.0.1` console typos.
- **Handoff Note:** Closed as benign local baseline; escalate if `0xC000006A` spikes rapidly on one account (brute force) or spreads across many accounts from one external IP (password spraying).
