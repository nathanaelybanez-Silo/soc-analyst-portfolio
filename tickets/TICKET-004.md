# TICKET-004: Spoofed Vendor Billing Phish and Proxy Click Check (Simulated Lab)

- **Date:** 2026-12-15
- **Timer Limit:** 35m
- **Time Spent:** 12m
- **Verdict:** True Positive

Simulated lab artifact using documentation IPs and domains.

## Manager Brief
A spoofed billing email claiming to be from `vendor-portal.example` bypassed the mail gateway despite failing DMARC (`dmarc=fail` with `dis=none`) and landed in `frontdesk@hotel-ops.example`. Proxy logs confirm user `c.dizon` on `10.20.14.33` clicked the link and loaded the phishing page (`HTTP 200`). Treat this as high priority: reset `c.dizon`'s credentials, block `login-check.example.net` on the web filter, check proxy logs for a `POST` submission, and fix the `dis=none` DMARC override.

## Evidence & Network Path
- **Sending Relay:** `mail-relay.example.net` (`198.51.100.77`) -> `mx.hotel-ops.example` (`10.20.1.25`)
- **Visible `From:` / `Reply-To:`:** `accounts@vendor-portal.example` / `urgent-desk@fast-invoice.example.net`
- **Authentication Results:**
  - `spf=pass` (`smtp.mailfrom=bounce@billing-notices.example.net`)
  - `dkim=pass` (`header.d=billing-notices.example.net`)
  - `dmarc=fail (p=reject dis=none)` (`header.from=vendor-portal.example`)
- **Phishing Link (Defanged):** `hxxps://vendor-portal[.]example[.]login-check[.]example[.]net/auth?inv=8841`
  - **Full Hostname (FQDN):** `vendor-portal[.]example[.]login-check[.]example[.]net`
  - **Registered Root Domain:** `example[.]net`
- **Proxy Click Evidence (`UTC`):** `06:14:05Z` | `src=10.20.14.33` | `user=c.dizon` | `GET /auth?inv=8841 HTTP/1.1 200`

## Verdict & What Went Wrong
- At first I listed the entire hostname (`vendor-portal.example.login-check.example.net`) as the real domain instead of separating the full FQDN from the registered root domain (`example.net`).
- Confirmed True Positive because SPF and DKIM only passed on the attacker's lookalike domain (`billing-notices.example.net`), DMARC alignment failed against `vendor-portal.example`, and the proxy log proved `c.dizon` loaded the page (`HTTP 200`).

## Escalation & Next Steps
- **User & Endpoint Containment:** Reset `c.dizon`'s password, revoke active sessions, clear saved browser credentials, and run an endpoint malware scan on `10.20.14.33`.
- **Network & Proxy Action:** Block `login-check[.]example[.]net` and `fast-invoice[.]example[.]net` on the proxy/firewall (Fortinet, WatchGuard, or Cisco ASA), check other internal hosts for outbound traffic to `198.51.100.77` or `login-check[.]example[.]net`, and inspect proxy logs for any follow-up `HTTP POST` credential submission.
- **Mail Gateway Fix:** Escalate to the mail administrator to remove the `dis=none` disposition override so `p=reject` actively blocks unaligned messages.
