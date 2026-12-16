# TICKET-006: Linux SSH Brute Force, Sudo Backdoor & Shadow Read (Simulated Lab)

- **Date:** 2026-12-16
- **Timer Limit:** 35m
- **Time Spent:** 18m
- **Verdict:** True Positive

Simulated lab artifact indexed and queried in Splunk Enterprise (`sourcetype=linux_secure`).

## Manager Brief
External IP `203[.]0[.]113[.]91` brute-forced SSH on Linux host `srv-web-02` and authenticated as `deploy` (`PID 14822`). Within 44 seconds, the attacker used `sudo` as `root` to create a backdoor sudoer account named `sysmaint` and read `/etc/shadow` password hashes before disconnecting. Treat this as critical: block `203[.]0[.]113[.]91`, delete `sysmaint`, rotate credentials for `deploy` and all local users in `/etc/shadow`, and enforce SSH key-only authentication.

## Evidence & Network Path
- **Target Host:** `srv-web-02` (Linux `auth.log`)
- **Attacker Source IP:** `203[.]0[.]113[.]91` (source ports `41204` to `41239` targeting SSH)
- **Filtered Out as Unrelated:**
  - `07:40:12` to `07:40:14` (`CRON[14790]`): Scheduled `root` cron job opening and closing normally.
  - `07:41:12` (`sshd[14820]`): Single failed password attempt for `backup` from `198[.]51[.]100[.]44` (`port 55102`) with no follow-up logon.
- **Timeline (UTC):**
  1. `07:41:03` to `07:41:05` (`PID 14811`, `14813`): Failed password attempts for `invalid user admin` and `invalid user ubnt` from `203[.]0[.]113[.]91` (confirming neither account exists on `srv-web-02`).
  2. `07:41:07` to `07:41:09` (`PID 14815`, `14817`): Failed password attempts for `deploy` (no `invalid user` tag, confirming `deploy` is a valid account).
  3. `07:41:14` (`PID 14822`): `Accepted password for deploy from 203[.]0[.]113[.]91 port 41239 ssh2` and `session opened for user deploy(uid=1002)`.
  4. `07:41:58` (`sudo` / `useradd[14855]`): `deploy` ran `/usr/sbin/useradd -m -s /bin/bash -G sudo sysmaint` as `USER=root`, creating persistent sudoer `sysmaint` (`UID=1005`, `GID=1005`).
  5. `07:42:31` (`sudo`): `deploy` ran `/bin/cat /etc/shadow` as `USER=root` to dump local password hashes.
  6. `07:43:02` (`PID 14822`): SSH session closed for `deploy` (session duration: `1m 48s`).

## Splunk Verification
![Splunk search showing sshd brute force, sudo useradd, and /etc/shadow read](../evidence/ticket-006-splunk.png)

## Verdict & What Went Wrong
- When building the Splunk query for `sourcetype=linux_secure`, `process=sudo` initially missed the `sudo` lines because `sudo:` does not include a `[PID]` bracket in `auth.log`; adding `"sudo:"` as a keyword term surfaced all 12 relevant events cleanly.
- Confirmed True Positive because SSH brute-force probes on `203[.]0[.]113[.]91` led directly to an accepted `deploy` shell, unauthorized `sudo` backdoor creation (`sysmaint`), and `/etc/shadow` credential harvesting.

## Escalation & Next Steps
- **Account & Host Eradication:** Delete backdoor account `sysmaint` (`userdel -r sysmaint`), reset `deploy` credentials, and rotate passwords for all accounts listed in `/etc/shadow` since hashes were exposed for offline cracking.
- **SSH & Firewall Hardening:** Block `203[.]0[.]113[.]91` at the perimeter firewall, disable SSH password authentication (`PasswordAuthentication no` in `/etc/ssh/sshd_config`), and audit `/home/deploy/.ssh/authorized_keys` and `/home/sysmaint` for unauthorized keys.
- **Detection Rule:** `rules/linux_ssh_bruteforce_sudo_persistence.spl`
