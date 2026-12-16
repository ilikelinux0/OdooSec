# OdooSec: Fail2ban, Network Access Control & SOC Dashboard

Two Odoo 17 modules (`fail2ban_logger` and `security_soc_dashboard`) plus a
root-owned Linux helper that combine external attacks (Fail2ban bans), login
telemetry, company network access control, and internal activity (OCA `auditlog`)
on a single Security Operations dashboard.

```
                      Linux host                                       Odoo (runs as user "odoo")
 ┌──────────────────────────────────────────────┐        ┌──────────────────────────────────────────────┐
 │ sshd / Odoo log ──> fail2ban-server (root)   │        │ fail2ban_logger                               │
 │                         │ writes             │  read  │   fail2ban.bridge  ── SQLite, mode=ro ──┐     │
 │                         ▼                    │ <───── │   fail2ban.ban  (cron every 2 min) <────┘     │
 │   /var/lib/fail2ban/fail2ban.sqlite3 (ACL r) │        │   fail2ban.config.wizard                      │
 │                                              │        │          │ sudo -n helper <cmd> <args>        │
 │   /usr/local/bin/odoo-f2b-helper (root) <────┼────────┼──────────┘                                    │
 │     validates args, renders jail.d + filter, │        ├──────────────────────────────────────────────┤
 │     fail2ban-client -t, reload, rollback     │        │ auditlog (OCA)  auditlog.log                  │
 └──────────────────────────────────────────────┘        ├──────────────────────────────────────────────┤
                                                         │ security_soc_dashboard                        │
                                                         │   soc.login.event  (allowed & blocked logins) │
                                                         │   ir.http / res.users (network & remote pass) │
                                                         │   soc.alert        (correlation cron, 5 min)  │
                                                         │   soc.dashboard    (one per analyst)          │
                                                         │   soc.work.session (work hours & overtime)    │
                                                         │   soc.agent.*      (AI chat & approvals)      │
                                                         └──────────────────────────────────────────────┘
```

## Repository layout

```
addons/
  auditlog/                 OCA auditlog (Odoo 17)
  fail2ban_logger/          depends: base
    lib/f2b_sqlite.py       pure-Python read-only Fail2ban SQLite reader
    models/fail2ban_bridge.py AbstractModel: only code that reads DB or calls sudo
    models/fail2ban_ban.py  imported bans, sync cron, unban action
    wizard/                 jail configuration wizard (preview / apply / status)
    log_hardening.py        escapes control characters in Odoo's auth log lines
  security_soc_dashboard/   depends: fail2ban_logger, auditlog, mail
    models/res_users.py     login telemetry, network enforcement, temporary remote passes
    models/ir_http.py       instant active-session revocation on expired/outside-network access
    models/soc_login_event.py login event log, GeoIP resolution, manager To-Do alerts
    models/soc_alert.py     correlation rules and alert workflow
    models/soc_dashboard.py unified SOC dashboard (computed fields, 10s auto-refresh)
    models/res_config_settings.py Security > Settings page with anti-lockout protection
linux/
  install.sh                one-step installer for native Linux Odoo hosts
  odoo-f2b-helper           root-owned Fail2ban helper (bash)
  odoo-f2b-helper.sudoers   least-privilege sudoers rule
scripts/
  seed_lab_data.py          seeds synthetic lab data for demos and development
```

## Quick install on Linux (recommended)

On a native Linux Odoo host (not Docker), run the one-step installer from `linux/`:

```bash
cd linux
sudo ./install.sh
# Optional: pass extra options to 'odoo-f2b-helper apply' after --
sudo ./install.sh -- --ignoreip 192.168.56.0/24
```

Alternatively, follow the manual steps below.

---

## Step 1: Prerequisites

- Odoo 17.0 installed natively on the same Linux host as Fail2ban (a containerized
  Odoo cannot reach the host's sudo or Fail2ban socket; Docker Compose is provided
  for lab/UI development and unit tests).
- Fail2ban 0.11 or newer, `sudo`, `acl`: `sudo apt install fail2ban acl sudo`
- Optional: `geoip2` Python package + `GeoLite2-Country.mmdb` (in
  `addons/security_soc_dashboard/data/GeoLite2-Country.mmdb` or
  `/usr/share/GeoIP/GeoLite2-Country.mmdb`) for country resolution on public IPs.

Example `odoo.conf`:

```ini
[options]
logfile = /var/log/odoo/odoo-server.log
log_level = info                     ; "Login failed" lines are INFO
proxy_mode = True                    ; required behind Nginx/Apache/Cloudflare
fail2ban_db_path = /var/lib/fail2ban/fail2ban.sqlite3
fail2ban_helper_path = /usr/local/bin/odoo-f2b-helper
```

## Step 2: Install the helper and the sudo rule (as root)

```bash
# 1. Review site settings at the top of linux/odoo-f2b-helper (ODOO_LOG, ODOO_PORTS, ALLOWED_JAILS)
sudo install -o root -g root -m 0755 linux/odoo-f2b-helper /usr/local/bin/odoo-f2b-helper

# 2. Validate and install the sudoers rule
sudo visudo -cf linux/odoo-f2b-helper.sudoers
sudo install -o root -g root -m 0440 linux/odoo-f2b-helper.sudoers /etc/sudoers.d/odoo-f2b-helper

# 3. Verify as the odoo user
sudo -u odoo sudo -n /usr/local/bin/odoo-f2b-helper status
sudo -u odoo sudo -n /usr/local/bin/odoo-f2b-helper render
```

Keep `/usr/local/bin/odoo-f2b-helper` root-owned and non-writable by `odoo`.
If your Odoo systemd unit sets `NoNewPrivileges=yes`, sudo elevation will fail
and must be removed from the unit file.

## Step 3: Let Odoo read the Fail2ban database (read-only)

```bash
sudo setfacl -m u:odoo:x  /var/lib/fail2ban
sudo setfacl -m u:odoo:r  /var/lib/fail2ban/fail2ban.sqlite3
sudo setfacl -d -m u:odoo:r /var/lib/fail2ban
sudo -u odoo sqlite3 "file:/var/lib/fail2ban/fail2ban.sqlite3?mode=ro" "select count(*) from bans;"
```

Odoo opens the SQLite file with `mode=ro`. Optionally increase retention in
`/etc/fail2ban/fail2ban.local`:

```ini
[DEFAULT]
dbpurgeage = 7d
dbmaxmatches = 20
```

## Step 4: Install and configure the Odoo modules

```bash
odoo-bin -c /etc/odoo/odoo.conf -d prod -i security_soc_dashboard --stop-after-init
```

Then in Odoo:

1. **Settings > Users**: assign **SOC: Analyst** (read-only dashboards, alerts,
   logins, audit logs) and **SOC: Manager** (ban/unban, jail configuration,
   temporary remote access, SOC settings).
2. **Settings > Technical > Audit > Rules**: subscribe to create/write/unlink on
   sensitive models (`res.users`, `res.groups`, `res.partner`, `res.partner.bank`,
   `account.move`, `account.payment`, `hr.employee`, `ir.rule`, `ir.model.access`,
   `ir.config_parameter`).
3. **Security > Fail2ban > Configure jails**: add your office/VPN ranges in
   **Never ban**, preview, and apply.
4. **Security > Settings**: configure company network enforcement, allowed
   office CIDR ranges (remove `127.0.0.1,172.16.0.0/12` behind a reverse proxy
   with `proxy_mode = True`), notification cooldown, Fail2ban jail,
   correlation thresholds, work hours and overtime, log retention, and the
   SOC Agent.
5. **Security > Remote Access**: grant time-limited IP-scoped remote passes to
   internal employees when needed (portal users are exempt).

## SOC dashboard features

- **Network access control:** logins from outside the company networks are
  blocked and logged; SOC Managers grant time-limited, IP-scoped remote passes
  (**Security > Remote Access**). Portal users are exempt.
- **Work hours, overtime and work sessions** (**Security > Work Session**):
  employees outside the configured hours or at weekends are logged out unless a
  manager approved overtime; each session records login, last activity, logout
  and worked/overtime hours. Enforced by default with the timezone set to UTC:
  set the timezone and hours in **Security > Settings** after installing.
  System administrators and SOC Managers are exempt.
- **Log retention:** a daily job deletes login events, closed work sessions and
  audit log entries older than the configured number of days (0 = keep forever).
- **SOC Agent** (lab use): a chat panel on the dashboard backed by Google
  Gemini. It investigates with read-only tools (alerts, logins, bans, audit
  logs, account timeline, "is this login unusual?") and can only *propose*
  actions such as blocking an IP; a SOC Manager approves or rejects each one.
  "Ask the agent" buttons on alerts, login events and bans open it with a
  question ready. On the free tier Google may use the data sent, so keep it to
  lab data. Roadmap: `docs/soc-agent-roadmap.md`.

## Correlation rules

| Rule | Fires when | Severity |
|---|---|---|
| `banned_ip_login` | A successful login (`status = allowed`) occurs from an IP banned in any jail within the lookback window (default 7 days) | High |
| `targeted_account_new_ip` | Fail2ban saw failed logins against account X, and X then logs in successfully from an IP it has not used in the known-IP window (default 30 days) | High |
| `mass_deletion` | One user deletes N+ sensitive records within the configured time window (default 20 records / 10 minutes) | High |
| Follow-up escalation | A login alert's user modifies/deletes sensitive records within the follow-up window (default 60 minutes) | Escalated to Critical |

## Local lab & tests (Docker Compose)

```bash
docker compose up -d
# Run module tests
docker compose run --rm odoo odoo -d odoosec -u fail2ban_logger,security_soc_dashboard \
  --test-tags "/fail2ban_logger,/security_soc_dashboard" --stop-after-init --http-port 8070

# Seed lab data (never run on production)
docker compose run --rm -T odoo odoo shell -d odoosec --no-http < scripts/seed_lab_data.py
```

See [RELEASE_NOTES.md](RELEASE_NOTES.md) for detailed release history.
