# Odoo SOC: Fail2ban + audit log correlation

Two Odoo 17 modules and a small root-owned helper that put external attacks
(Fail2ban bans) and internal activity (OCA `auditlog`, plus successful logins)
on one screen, and raise alerts when they line up.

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
                                                         │   soc.login.event  (hook on _update_last_login)│
                                                         │   soc.alert        (correlation cron, 5 min)  │
                                                         │   soc.dashboard    (one per analyst)          │
                                                         └──────────────────────────────────────────────┘
```

## Repository layout

```
fail2ban_logger/            depends: base
  lib/f2b_sqlite.py         pure-Python reader for the Fail2ban DB (no Odoo imports, unit-testable)
  models/fail2ban_bridge.py AbstractModel: the only code that reads the DB or calls sudo
  models/fail2ban_ban.py    imported bans, sync cron, unban action
  wizard/                   jail configuration wizard (preview / apply / status)
  log_hardening.py          escapes control characters in Odoo's auth log lines
security_soc_dashboard/     depends: fail2ban_logger, auditlog
  models/res_users.py       records every accepted password with client IP
  models/soc_alert.py       correlation rules and alert workflow
  models/soc_dashboard.py   the unified dashboard (computed fields, no stored copies)
linux/
  odoo-f2b-helper           root helper (bash)
  odoo-f2b-helper.sudoers   the single sudo rule
```

## Changes from the original design, and why

**1. The helper never moves files written by Odoo.** In the original plan Odoo
writes `jail.local` into `/tmp` and root copies it into `/etc/fail2ban`. Fail2ban
runs as root and its config can define the shell commands it runs on a ban
(`action = ...[actionban="..."]`). So whoever controls that file gets root, and
the file is controlled by anyone who compromises Odoo, a large web application.
`/tmp` adds symlink and race problems on top. Instead, Odoo passes a handful of
values as arguments (`--maxretry 5 --bantime 3600 ...`), the helper validates
each one against a strict pattern and renders the config from its own
templates. The wizard's "Preview" calls the same renderer, so you still see the
exact generated config in the UI.

**2. No sudo rule for `fail2ban-client`.** `fail2ban-client set <jail> action
<act> actionban <cmd>` changes what Fail2ban executes as root, and in sudoers a
`*` in the arguments also matches spaces, so a "just unban" rule such as
`fail2ban-client set * unbanip *` permits much more than it appears to. Ban,
unban and status therefore go through the helper, which only accepts jails from
`ALLOWED_JAILS` and syntactically valid IPs.

**3. Bans are copied into Odoo, not read live.** Odoo list views need a model,
and Fail2ban purges its history after `dbpurgeage` (one day by default). A cron
imports new rows every two minutes, so history persists, searches use Postgres
indexes, and correlation queries can join against it.

**4. Login IPs are recorded.** Correlating "IP X attacked us" with "user Y did
something" needs a link between IPs and users. OCA `auditlog` stores the
session, not the client address, and Odoo 17 keeps no login IPs. The SOC module
records every accepted password with `remote_addr` in `soc.login.event`.

**5. Targeted accounts are extracted from Fail2ban's evidence.** Fail2ban keeps
the log lines that triggered each ban. For the Odoo jail those lines contain the
login that was being guessed, which gives a second correlation key: "someone
brute-forced `ayse@company.com` from abroad, and an hour later `ayse` logs in
from an address she has never used."

## Step 1: Prerequisites

- Odoo 17.0, on-premise, on the same host as Fail2ban (not in a container; a
  containerized Odoo cannot reach the host's sudo or Fail2ban socket).
- `auditlog` from OCA `server-tools`, branch 17.0, in your addons path.
- Fail2ban 0.11 or newer (older works, with less information), `sudo`, `acl`:
  `sudo apt install fail2ban acl`

`odoo.conf`:

```ini
[options]
logfile = /var/log/odoo/odoo-server.log
log_level = info                     ; "Login failed" lines are INFO: warn would hide them from Fail2ban
proxy_mode = True                    ; only behind nginx/Apache that sets X-Forwarded-For
fail2ban_db_path = /var/lib/fail2ban/fail2ban.sqlite3
fail2ban_helper_path = /usr/local/bin/odoo-f2b-helper
```

Also check that no `log_handler` entry raises `odoo.addons.base.models.res_users`
above INFO. If the server sits behind a CDN or external load balancer, host
firewall bans will not see real client addresses; Fail2ban then needs to act on
the proxy instead.

## Step 2: Install the helper and the sudo rule (as root, once)

```bash
# 1. Review the site settings at the top of the script (ODOO_LOG, ODOO_PORTS, ALLOWED_JAILS)
sudo install -o root -g root -m 0755 linux/odoo-f2b-helper /usr/local/bin/odoo-f2b-helper

# 2. Sudo rule: validate first, then install with the right mode
sudo visudo -cf linux/odoo-f2b-helper.sudoers
sudo install -o root -g root -m 0440 linux/odoo-f2b-helper.sudoers /etc/sudoers.d/odoo-f2b-helper

# 3. Check from the odoo account
sudo -u odoo sudo -n /usr/local/bin/odoo-f2b-helper status
sudo -u odoo sudo -n /usr/local/bin/odoo-f2b-helper render
```

The script and `/usr/local/bin` must stay root-owned and not writable by
`odoo`; otherwise the sudo rule is a root shell.

If the Odoo systemd unit has `NoNewPrivileges=yes` (some hardened units do),
sudo cannot elevate from inside Odoo. Either drop that setting for the Odoo
service or move the helper behind a root-owned systemd socket/service and call
that instead.

## Step 3: Let Odoo read the Fail2ban database (read-only)

```bash
sudo setfacl -m u:odoo:x  /var/lib/fail2ban
sudo setfacl -m u:odoo:r  /var/lib/fail2ban/fail2ban.sqlite3
sudo setfacl -d -m u:odoo:r /var/lib/fail2ban     # files created later (journal, recreated DB) inherit it
sudo -u odoo sqlite3 "file:/var/lib/fail2ban/fail2ban.sqlite3?mode=ro" "select count(*) from bans;"
```

Odoo opens the file with `mode=ro`, so it cannot write to Fail2ban's state even
by mistake. Optionally keep more history and evidence lines in Fail2ban itself,
in `/etc/fail2ban/fail2ban.local` (check the section name in your
`fail2ban.conf`):

```ini
[DEFAULT]
dbpurgeage = 7d
dbmaxmatches = 20
```

## Step 4: Install the modules

```bash
odoo-bin -c /etc/odoo/odoo.conf -d prod -i security_soc_dashboard --stop-after-init
```

Then in Odoo:

1. Settings > Users: give analysts **SOC: Analyst**, and the people allowed to
   ban, unban and change jails **SOC: Manager** (admin gets it on install).
2. Settings > Technical > Audit > Rules: create rules for the sensitive models
   (users, groups, partners, bank accounts, invoices, payments, employees,
   access rules) and click **Subscribe**. Log create/write/unlink; avoid logging
   reads on busy models, it is expensive.
3. Security > Fail2ban > Configure jails: set your office/VPN ranges in **Never
   ban**, click **Preview configuration**, then **Apply to server**.
4. Adjust thresholds in Settings > Technical > System Parameters
   (`security_soc_dashboard.*`), including the list of sensitive models.

## How the correlation works

| Rule | Fires when | Severity |
|---|---|---|
| `banned_ip_login` | A password is accepted from an address banned in any jail during the previous 7 days | High |
| `targeted_account_new_ip` | Fail2ban's evidence shows guesses against login X, and X then logs in from an address it has not used in 30 days | High |
| `mass_deletion` | One user deletes 20+ records of sensitive models within 10 minutes | High |
| Follow-up | A login alert's user changes sensitive records within 60 minutes | Escalated to Critical, audit entries attached |

Alerts are deduplicated with a unique key, so the cron can rerun safely.
Analysts acknowledge or close them; managers can block the address (via the
helper) straight from the alert.

## Step 5: Demo scenario (good for the jury)

From a second machine that is not in **Never ban**:

```python
import xmlrpc.client
common = xmlrpc.client.ServerProxy("https://odoo.example.com/xmlrpc/2/common")
for i in range(6):
    print(common.authenticate("prod", "demo.user@example.com", f"wrong-{i}", {}))
```

1. On the server: `sudo fail2ban-regex /var/log/odoo/odoo-server.log /etc/fail2ban/filter.d/odoo-login.conf`
   should report matches, and `sudo fail2ban-client status odoo-login` shows the ban.
2. In Odoo: the ban appears on the dashboard, with `demo.user@example.com` under
   **Accounts tried**.
3. Unban the address from the dashboard, then log in correctly as that user
   from the same machine: a **Login from a banned address** alert appears.
4. As that user, delete or edit a few partners: the alert escalates to
   **Critical** with the audit entries attached.

## Tests

```bash
odoo-bin -c odoo.conf -d test_soc -i security_soc_dashboard --test-enable --stop-after-init
```

The `fail2ban_logger` tests build a temporary SQLite file with Fail2ban's schema
and check import, idempotency, active-state tracking and that unban passes only
validated arguments to the helper. The SOC tests cover login extraction and the
two login rules.

## Threat model of the bridge, in short

| If an attacker controls... | They can... | They cannot... |
|---|---|---|
| An Odoo account with SOC Manager | Unban addresses, change thresholds, ban addresses | Run commands as root, write arbitrary Fail2ban config, touch jails outside `ALLOWED_JAILS` |
| Code execution as the `odoo` OS user | The same, plus read the Fail2ban DB | The same as above: the helper validates everything it gets |
| Login form input | Their own failed-login lines | Forge extra log lines (control characters are escaped by `log_hardening.py`), evade the filter with spaces in the login, or shift the extracted IP by putting " from x" in the login |

Two findings worth testing yourself and writing up:

- Whether your Odoo version writes a newline from the login field into the log
  unescaped. If it does, an attacker can forge "Login failed ... from
  <victim IP>" lines and get any address banned (for example the admin's).
- Odoo's documented filter uses `login:\S+`, which does not match logins
  containing spaces, so such attempts never count toward a ban.

## Porting to Odoo 18

- Replace `<tree>` with `<list>` in all views and `tree` with `list` in `view_mode`.
- Remove `numbercall` and `doall` from the two `ir.cron` records.
- Odoo 18 records login IPs in `res.device.log`; you can keep `soc.login.event`
  (simplest) or read from that model instead.

## Known limitations and next steps

- Follow-up escalation matches on user and time, not session, so a legitimate
  session running in parallel can be attached to an alert. Linking login events
  to `auditlog.http.session` would tighten this.
- The dashboard is a plain form view with computed lists: robust and pure XML,
  but it refreshes on demand. An Owl client action could add charts and auto
  refresh without changing any model.
- `soc.alert` is a clean, structured input for an automated triage layer
  (summaries, enrichment, suggested response) if the project grows in that
  direction.
