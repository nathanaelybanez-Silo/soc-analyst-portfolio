# TICKET-003: RDP Brute Force and Lateral Movement (Simulated Lab)

- **Date:** 2026-12-12 to 2026-12-13
- **Timer Limit:** 35m 
- **Time Spent:** 35m (two sittings)
- **Verdict:** True Positive

Simulated lab log using documentation IPs.

## Manager Brief
An external IP (`203.0.113.45`) guessed the `administrator` password on `HOST-GW01` over RDP and stayed logged in for 2 minutes 41 seconds. Before signing out, that session used `svc_sql` credentials to reach internal host `10.10.20.15`. Treat this as critical: block the source IP, pull RDP off the public internet, reset both passwords, and check `10.10.20.15`.

## Evidence & Network Path
- **Hosts:** `HOST-GW01` -> `10.10.20.15`
- **Source IP:** `203.0.113.45` (source ports climbed from `51402` to `51439` toward TCP `3389`)
- **Filtered out as unrelated:**
  - `127.0.0.1` (`m.reyes`, `LogonType=2`): local console password typos (`0xC000006A`).
  - `198.51.100.19` (`svc_backup`, `LogonType=3`): one failed network login, no follow-up session.
  - `NT AUTHORITY\SYSTEM` (`0x3e7`, `LogonType=5`): normal `services.exe` startup.
- **Timeline (UTC):**
  1. `14:01:03Z` — `4625` on `admin` (`0xC0000064`, account does not exist).
  2. `14:01:05Z`–`14:01:12Z` — four `4625` failures on `administrator` (`0xC000006A`, account exists, wrong password).
  3. `14:01:14Z` — `4624` (`LogonType=10`, `TargetLogonId=0x9f4a2`), `4627` (`BUILTIN\Administrators`), and `4672` (`SeDebugPrivilege`, `SeImpersonatePrivilege`).
  4. `14:02:40Z` — `4648` explicit credentials from `administrator` to `10.10.20.15` as `svc_sql` (`LogonType=3`).
  5. `14:03:55Z` — `4634` logoff for `0x9f4a2` (`2m 41s` total).

## Verdict & What Went Wrong
- At first I grouped `127.0.0.1` and `198.51.100.19` together as private IPs before checking that `127.0.0.0/8` is loopback and `198.51.100.19` was a separate failed external attempt.
- I also missed `4625` and `4648` on my first pass of the chain, blamed the `14:01:03Z` -> `14:01:05Z` shift on port numbers instead of `SubStatus` (`0xC0000064` vs `0xC000006A`), and mis-added the session duration before recalculating `2m 41s`.
- Called it a True Positive anyway because `4624` + `4627` + `4672` on `0x9f4a2` followed failed RDP logins and jumped straight into `4648` toward `10.10.20.15`.

## Escalation & Next Steps
- **Containment:** Block `203.0.113.45` on the edge firewall (Fortinet, WatchGuard, or Cisco ASA), close public inbound TCP `3389` behind VPN + MFA, and reset `administrator` and `svc_sql` passwords.
- **Follow-up check:** Review `10.10.20.15` for new scheduled tasks, accounts, or SQL activity.
- **Detection rule:** `rules/win_rdp_bruteforce_to_lateral.spl` (note: `4648` does not always carry the original attacker `IpAddress`, so correlate `4648` on `Computer` + `SubjectUserName` during tuning).
