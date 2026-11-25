# Security Operations Dashboard (`security_soc_dashboard`) — v17.0.1.1.0

## Summary of Changes

This release adds network-based access control, time-limited remote access passes, instant session enforcement, GeoIP country resolution, manager activity notifications, and UI/configuration enhancements while preserving existing Fail2ban and OCA Auditlog correlation workflows.

---

## New Features & Enhancements

### 1. Company Network Restriction & Login Telemetry (`res.users`, `soc.login.event`)
- **IP / CIDR Whitelisting:** Enforces login access against `security_soc_dashboard.company_networks` when `security_soc_dashboard.enforce_company_network` is enabled.
- **Outside-Network Block Logging:** Logs blocked login attempts with `status = blocked` and `reason = outside_network`, capturing client IP, user agent, timestamp, and country even when valid credentials were entered from an unauthorized network.
- **GeoIP Country Resolution:** Resolves public IPv4/IPv6 addresses to country names using MaxMind `GeoLite2-Country.mmdb` (`geoip2`), labeling private/loopback/RFC1918 ranges as `Local / Private Network`.

### 2. Temporary Remote Access & Instant Session Enforcement (`res.users`, `ir.http`, `views/res_users_remote_views.xml`)
- **Remote Access Management View (`Security > Remote Access`):** Allows `SOC: Manager` users to grant per-user temporary remote access (`soc_temp_remote_access`), specify allowed IPv4/IPv6 addresses or CIDR blocks (`soc_allowed_remote_ip`), set an expiration timestamp (`soc_remote_access_until`), monitor live status badges (`Off`, `Active`, `Expired`), and immediately revoke access via the **Revoke** button.
- **Instant Active-Session Kick (`ir.http._auth_method_user`):** Evaluates network access on authenticated HTTP/RPC requests. If a user's temporary access expires or is revoked mid-session, Odoo immediately invalidates their session (`SessionExpiredException`), redirects them to `/web/login`, and records a `blocked / outside_network` event.

### 3. Anti-Spam Manager Notifications (`soc.login.event`, `mail.thread`, `mail.activity.mixin`)
- **Clock-Icon To-Do Reminders:** Automatically schedules an Odoo To-Do activity (`mail.activity`) assigned to all active `SOC: Manager` users whenever an outside-network login block occurs.
- **Configurable Cooldown:** Suppresses duplicate notifications for the same `(login, ip)` pair within `security_soc_dashboard.notification_cooldown_minutes` (default: `60` minutes; set to `0` to notify on every attempt).
- **Transaction Savepoint Isolation:** Wraps notification creation in `env.cr.savepoint()` so audit records are always committed even if activity creation encounters an issue.

### 4. Dedicated SOC Settings & Anti-Lockout Safeguards (`res.config.settings`, `views/res_config_settings_views.xml`)
- **Human-Readable Settings Page (`Security > Settings`):** Replaces raw `ir.config_parameter` editing with labeled fields and `?` hover tooltips covering network enforcement, IP whitelists, alert cooldowns, Fail2ban jail names, correlation lookback windows, mass-deletion thresholds, and monitored models.
- **IP / CIDR Format Validation:** Validates IPv4, IPv6, and CIDR syntax (`ipaddress.ip_network`) on save for both `Security > Settings` and `Remote Access`.
- **Self-Lockout Prevention:** Blocks a `SOC: Manager` from saving an `Allowed Company Networks` list or revoking/modifying their own temporary remote access if doing so would cut off their current IP address.

### 5. Dashboard UI & Role-Based Access Control (`soc_dashboard.scss`, `soc_dashboard_auto_refresh.js`, `security/`)
- **Full-Width Layout:** Expands `.o_soc_dashboard` across the full viewport width on widescreen displays.
- **10-Second Auto-Refresh:** Automatically refreshes dashboard metrics and tables every 10 seconds while active, pausing when the browser tab is hidden or when modals/dropdowns are open.
- **Separation of Duties:**
  - `SOC: Manager`: Full access to Settings, Remote Access grants/revocations, Fail2ban bans, manual correlation, and alert resolution.
  - `SOC: Analyst`: Read-only access to Remote Access, no access to Settings, full investigative visibility into Dashboard, Alerts, Logins, Audit Logs, and Fail2ban bans.

---

## Important Configuration Notes for Admins & Users

1. **Timezone Behavior (`Access Expires At`):**
   - Managers enter expiration timestamps in **their own Odoo profile timezone**. Odoo stores the timestamp in **UTC** and enforces expiration globally at that exact instant regardless of the remote employee's local timezone.
2. **Production Reverse Proxy (`proxy_mode = True`):**
   - In production behind Nginx/Apache/Cloudflare, `proxy_mode = True` **must** be enabled in `odoo.conf` and `127.0.0.1,172.16.0.0/12` must be removed from `Allowed Company Networks`; otherwise all external traffic will appear to originate from the proxy's local IP.
3. **GeoIP Database:**
   - Place `GeoLite2-Country.mmdb` in `security_soc_dashboard/data/GeoLite2-Country.mmdb` (or `/usr/share/GeoIP/GeoLite2-Country.mmdb`) for country resolution on public IP addresses.