# TICKET-003: RDP Brute Force, Privileged Logon & Lateral Movement (Simulated Lab)

- **Date:** 2026-12-13
- **Timer Limit:** 35m (split across two sessions)
- **Time Spent:** 35m
- **Verdict:** True Positive (Confirmed Intrusion & Lateral Movement Attempt)

## Manager Brief
External IP `203.0.113.45` brute-forced the built-in `administrator` account on `HOST-GW01` over RDP (`LogonType=10`), authenticated under session `0x9f4a2` with `BUILTIN\Administrators` privileges, and stayed connected for 2 minutes 41 seconds. Before logging off, the session used explicit `svc_sql` credentials (`EventID=4648`) to connect to internal host `10.10.20.15` (`LogonType=3`). Priority is critical because privileged credentials and an internal server were exposed; block `203.0.113.45`, remove public RDP exposure, reset both accounts, and audit `10.10.20.15`.

## Evidence & Network Path
- **Target Host:** `HOST-GW01` | **Secondary Host Pivoted To:** `10.10.20.15`
- **Attacker Source IP:** `203.0.113.45` (climbing ephemeral TCP ports `51402` -> `51439` targeting RDP `3389`)
- **Noise / Distractors Excluded:**
  - `127.0.0.1` (`m.reyes`, `LogonType=2`): Local loopback console typos (`0xC000006A`).
  - `198.51.100.19` (`svc_backup`, `LogonType=3`): Single failed network attempt with no follow-up logon.
  - `NT AUTHORITY\SYSTEM` (`0x3e7`, `LogonType=5`): Routine `services.exe` startup.
- **Correlated Attack Chain (`UTC`):**
  1. `14:01:03Z` — `4625` on `admin` (`SubStatus=0xC0000064`, nonexistent user).
  2. `14:01:05Z`–`14:01:12Z` — Four `4625` failures on `administrator` (`SubStatus=0xC000006A`, valid user / wrong password).
  3. `14:01:14Z` — `4624` (`LogonType=10`, `TargetLogonId=0x9f4a2`), `4627` (`BUILTIN\Administrators`), and `4672` (`SeDebugPrivilege`, `SeImpersonatePrivilege`).
  4. `14:02:40Z` — `4648` explicit-credential connection from `administrator` to `10.10.20.15` as `svc_sql` (`LogonType=3`).
  5. `14:03:55Z` — `4634` logoff closing `0x9f4a2` (session duration: `2m 41s` / `161s`).

## Verdict & What Went Wrong
- **Determination:** True Positive — confirmed external RDP compromise followed by lateral movement via `4648`.
- **Mistakes Caught During Review:** Initially grouped `127.0.0.1` (loopback) and `198.51.100.19` (RFC 5737 test IP) as private LAN ranges, skipped `4625` and `4648` when listing the chain, attributed the `14:01:03Z` -> `14:01:05Z` change to port numbers rather than `SubStatus` (`0xC0000064` vs. `0xC000006A`), and miscalculated session length before correcting to `2m 41s`.
- **CCNA & Security+ Concepts Refreshed:** Loopback (`127.0.0.0/8`) vs. RFC 1918 private (`10.0.0.0/8`) vs. RFC 5737 documentation ranges (`203.0.113.0/24`, `198.51.100.0/24`), ephemeral client ports to TCP `3389`, and lateral movement via explicit credentials (`4648`).

## Escalation & Next Steps
- **Containment Action:** Block `203.0.113.45` on the edge firewall (Fortinet / WatchGuard / Cisco ASA), disable direct internet-facing TCP `3389` (move behind VPN + MFA), reset `administrator` and `svc_sql` passwords, and revoke active sessions.
- **Detection Rule:** `rules/win_rdp_bruteforce_to_lateral.spl`
- **Handoff Note:** Escalated to Tier 2 / Incident Response to inspect `10.10.20.15` for persistence, unauthorized SQL queries, or follow-on `4624`/`4648` activity.
