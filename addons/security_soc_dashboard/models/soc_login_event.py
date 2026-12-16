from datetime import timedelta
import ipaddress
import logging
import os
import threading

from markupsafe import escape

from odoo import _, api, fields, models
from odoo.exceptions import UserError
from odoo.modules.module import get_module_resource
from odoo.tools import config

try:
    import geoip2.database
    import geoip2.errors
except ImportError:
    geoip2 = None

_logger = logging.getLogger(__name__)
_geoip_lock = threading.Lock()
_geoip_cache = {"path": None, "mtime": None, "reader": None}


class SocLoginEvent(models.Model):
    """One row per login attempt (allowed or blocked), with the client address."""

    _name = "soc.login.event"
    _inherit = ["mail.thread", "mail.activity.mixin"]
    _description = "Login Event"
    _order = "event_time desc, id desc"
    _rec_name = "login"

    user_id = fields.Many2one("res.users", string="User", index=True, ondelete="set null", readonly=True)
    login = fields.Char(readonly=True)
    ip = fields.Char("IP address", index=True, readonly=True)
    country = fields.Char("Country", default="Unknown", readonly=True)
    status = fields.Selection(
        [("allowed", "Allowed"), ("blocked", "Blocked")],
        string="Status",
        default="allowed",
        required=True,
        index=True,
        readonly=True,
    )
    reason = fields.Selection(
        [
            ("authenticated", "Authenticated"),
            ("invalid_credentials", "Invalid credentials"),
            ("outside_network", "Outside company network"),
        ],
        string="Reason",
        default="authenticated",
        required=True,
        index=True,
        readonly=True,
    )
    user_agent = fields.Char(readonly=True)
    event_time = fields.Datetime("When", required=True, index=True, readonly=True, default=fields.Datetime.now)
    notified = fields.Boolean(default=False, readonly=True)
    ip_ban_count = fields.Integer("Bans on this IP", compute="_compute_ip_ban_count")

    # Account & Remote Access Context (pulled from user_id)
    user_is_portal = fields.Boolean(compute="_compute_user_context")
    user_type_label = fields.Char("User Type", compute="_compute_user_context")
    user_account_active = fields.Char("Account Status", compute="_compute_user_context")
    user_2fa_status = fields.Char("Two-Factor Auth", compute="_compute_user_context")
    user_remote_status = fields.Selection(
        [
            ("active", "Active"),
            ("expired", "Expired"),
            ("off", "Off"),
            ("exempt", "Exempt (Portal)"),
            ("none", "No Linked User"),
        ],
        string="Remote Access Status",
        compute="_compute_user_context",
    )
    user_allowed_remote_ip = fields.Char("Approved Remote IP", compute="_compute_user_context")
    user_remote_access_until = fields.Datetime("Access Expires At", compute="_compute_user_context")

    # Request & Device Breakdown
    client_summary = fields.Char("Client / OS", compute="_compute_device_breakdown")
    request_channel = fields.Char("Channel", compute="_compute_device_breakdown")
    client_is_automated = fields.Boolean("Automated / Script Client", compute="_compute_device_breakdown")

    # Attack & Correlation Context
    recent_ip_attempts_24h = fields.Integer("IP Attempts (24h)", compute="_compute_correlation_context")
    recent_ip_blocked_24h = fields.Integer("IP Blocked (24h)", compute="_compute_correlation_context")
    recent_user_attempts_24h = fields.Integer("Account Attempts (24h)", compute="_compute_correlation_context")
    related_event_ids = fields.Many2many(
        "soc.login.event",
        string="Related Login Attempts (24h)",
        compute="_compute_correlation_context",
    )
    related_ban_ids = fields.Many2many(
        "fail2ban.ban",
        string="Fail2ban Bans on IP",
        compute="_compute_correlation_context",
    )
    related_alert_ids = fields.Many2many(
        "soc.alert",
        string="Related SOC Alerts",
        compute="_compute_correlation_context",
    )

    @api.depends("user_id")
    def _compute_user_context(self):
        for event in self:
            user = event.user_id.sudo()
            if not user:
                event.user_is_portal = False
                event.user_type_label = _("Unlinked / Unknown Account")
                event.user_account_active = _("N/A")
                event.user_2fa_status = _("N/A")
                event.user_remote_status = "none"
                event.user_allowed_remote_ip = _("N/A")
                event.user_remote_access_until = False
                continue

            event.user_is_portal = bool(user.share)
            event.user_type_label = _("Portal Customer") if user.share else _("Internal Employee")
            event.user_account_active = _("Active") if user.active else _("Archived / Disabled")
            totp_enabled = bool(getattr(user, "totp_enabled", False))
            event.user_2fa_status = _("Enabled") if totp_enabled else _("Disabled")

            if user.share:
                event.user_remote_status = "exempt"
                event.user_allowed_remote_ip = _("Not required (Portal)")
                event.user_remote_access_until = False
            else:
                event.user_remote_status = user.soc_remote_access_status or "off"
                event.user_allowed_remote_ip = user.soc_allowed_remote_ip or _("None configured")
                event.user_remote_access_until = user.soc_remote_access_until

    @api.depends("user_agent")
    def _compute_device_breakdown(self):
        automated_tokens = (
            "python", "curl", "wget", "postman", "httpx", "aiohttp",
            "go-http", "java/", "xmlrpc", "bot", "crawler", "scanner",
            "nikto", "sqlmap", "libwww",
        )
        for event in self:
            ua = (event.user_agent or "").strip()
            if not ua:
                event.client_summary = _("Empty / Missing User-Agent")
                event.request_channel = _("API / Automated Request")
                event.client_is_automated = True
                continue

            ua_lower = ua.lower()
            is_auto = any(token in ua_lower for token in automated_tokens)
            event.client_is_automated = is_auto
            event.request_channel = (
                _("API / RPC or Script") if is_auto else _("Web Browser (/web/login)")
            )

            # Detect OS
            if "windows nt" in ua_lower:
                os_name = "Windows"
            elif "iphone" in ua_lower or "ipad" in ua_lower:
                os_name = "iOS"
            elif "android" in ua_lower:
                os_name = "Android"
            elif "mac os x" in ua_lower or "macintosh" in ua_lower:
                os_name = "macOS"
            elif "linux" in ua_lower:
                os_name = "Linux"
            else:
                os_name = _("Other / Script")

            # Detect Browser / Client
            if is_auto:
                browser_name = ua.split()[0][:40]
            elif "edg/" in ua_lower:
                browser_name = "Edge"
            elif "opr/" in ua_lower or "opera" in ua_lower:
                browser_name = "Opera"
            elif "chrome/" in ua_lower and "chromium" not in ua_lower:
                browser_name = "Chrome"
            elif "firefox/" in ua_lower:
                browser_name = "Firefox"
            elif "safari/" in ua_lower:
                browser_name = "Safari"
            else:
                browser_name = _("Unknown Browser")

            event.client_summary = f"{os_name} · {browser_name}"

    @api.depends("ip", "login", "user_id", "event_time")
    def _compute_correlation_context(self):
        LoginEvent = self.env["soc.login.event"].sudo()
        Ban = self.env["fail2ban.ban"].sudo()
        Alert = self.env["soc.alert"].sudo()

        for event in self:
            anchor = event.event_time or fields.Datetime.now()
            window_start = anchor - timedelta(hours=24)

            if event.ip:
                ip_domain = [
                    ("ip", "=", event.ip),
                    ("event_time", ">=", window_start),
                    ("event_time", "<=", anchor),
                ]
                event.recent_ip_attempts_24h = LoginEvent.search_count(ip_domain)
                event.recent_ip_blocked_24h = LoginEvent.search_count(ip_domain + [("status", "=", "blocked")])
                event.related_ban_ids = Ban.search([("ip", "=", event.ip)], order="banned_at desc, id desc", limit=25)
            else:
                event.recent_ip_attempts_24h = 0
                event.recent_ip_blocked_24h = 0
                event.related_ban_ids = Ban

            if event.login:
                event.recent_user_attempts_24h = LoginEvent.search_count([
                    ("login", "=", event.login),
                    ("event_time", ">=", window_start),
                    ("event_time", "<=", anchor),
                ])
            else:
                event.recent_user_attempts_24h = 0

            # Related events in the 24h window matching same IP or same login (excluding current record)
            or_clauses = []
            if event.ip:
                or_clauses.append(("ip", "=", event.ip))
            if event.login:
                or_clauses.append(("login", "=", event.login))

            if or_clauses:
                rel_domain = [
                    ("id", "!=", event.id),
                    ("event_time", ">=", window_start),
                    ("event_time", "<=", anchor),
                ]
                if len(or_clauses) == 2:
                    rel_domain += ["|", or_clauses[0], or_clauses[1]]
                else:
                    rel_domain += or_clauses
                event.related_event_ids = LoginEvent.search(rel_domain, order="event_time desc, id desc", limit=25)
            else:
                event.related_event_ids = LoginEvent

            # Related SOC alerts matching IP or User
            alert_clauses = []
            if event.ip:
                alert_clauses.append(("ip", "=", event.ip))
            if event.user_id:
                alert_clauses.append(("user_id", "=", event.user_id.id))

            if alert_clauses:
                alert_domain = (
                    ["|", alert_clauses[0], alert_clauses[1]] if len(alert_clauses) == 2 else alert_clauses
                )
                event.related_alert_ids = Alert.search(alert_domain, order="event_time desc, id desc", limit=25)
            else:
                event.related_alert_ids = Alert

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if vals.get("ip") and not vals.get("country"):
                vals["country"] = self._soc_resolve_country(vals["ip"])
        records = super().create(vals_list)
        for rec in records:
            if rec.status == "blocked" and rec.reason == "outside_network":
                try:
                    with self.env.cr.savepoint():
                        rec._soc_notify_managers_with_cooldown()
                except Exception:
                    _logger.exception("SOC: failed to create manager activity for login event %s", rec.id)
        return records

    def _soc_notify_managers_with_cooldown(self):
        self.ensure_one()
        raw_cooldown = self.env["ir.config_parameter"].sudo().get_param(
            "security_soc_dashboard.notification_cooldown_minutes", "60"
        )
        try:
            cooldown_minutes = int(raw_cooldown) if raw_cooldown not in (False, None, "") else 60
        except (TypeError, ValueError):
            cooldown_minutes = 60
        if cooldown_minutes > 0:
            cutoff = fields.Datetime.now() - timedelta(minutes=cooldown_minutes)
            recent_same_pair = self.search_count([
                ("id", "!=", self.id),
                ("login", "=", self.login),
                ("ip", "=", self.ip),
                ("status", "=", "blocked"),
                ("reason", "=", "outside_network"),
                ("notified", "=", True),
                ("event_time", ">=", cutoff),
            ])
            if recent_same_pair:
                _logger.info(
                    "SOC: skipping duplicate manager notification for %s (%s) within %sm cooldown",
                    self.login,
                    self.ip,
                    cooldown_minutes,
                )
                return

        manager_group = self.env.ref("security_soc_dashboard.group_soc_manager", raise_if_not_found=False)
        if not manager_group:
            _logger.warning("SOC: group_soc_manager not found; cannot notify managers")
            return

        managers = manager_group.users.filtered(lambda u: u.active and not u.share)
        if not managers:
            _logger.warning("SOC: no active users in group_soc_manager; cannot notify managers")
            return

        todo_type = (
            self.env.ref("mail.mail_activity_data_todo", raise_if_not_found=False)
            or self.env["mail.activity.type"].sudo().search([("res_model", "=", False)], limit=1)
        )
        if not todo_type:
            _logger.warning("SOC: no global mail.activity.type found; cannot notify managers")
            return

        model_id = self.env["ir.model"]._get_id(self._name)
        summary = _("Blocked outside-network login: %s") % (self.login or _("Unknown"))
        note = _(
            "User <b>%s</b> entered valid credentials from outside the company network.<br/>"
            "IP Address: <b>%s</b> (%s)<br/>"
            "Open <i>Security &gt; Remote Access</i> to grant temporary access if authorized."
        ) % (
            escape(self.login or _("Unknown")),
            escape(self.ip or _("Unknown")),
            escape(self.country or "Unknown"),
        )
        Activity = self.env["mail.activity"].sudo()
        today = fields.Date.context_today(self)
        for manager in managers:
            Activity.create({
                "res_model_id": model_id,
                "res_id": self.id,
                "activity_type_id": todo_type.id,
                "user_id": manager.id,
                "date_deadline": today,
                "summary": summary,
                "note": note,
            })
        self.notified = True

    def action_mark_activities_done(self):
        domain = [
            ("res_model", "=", self._name),
            ("res_id", "in", self.ids),
        ]
        if not self.env.user.has_group("security_soc_dashboard.group_soc_manager"):
            domain.append(("user_id", "=", self.env.uid))
        activities = self.env["mail.activity"].sudo().search(domain)
        if activities:
            activities.action_feedback(feedback=_("Reviewed by %s") % self.env.user.name)
        return {
            "type": "ir.actions.client",
            "tag": "reload",
        }

    def action_ask_agent(self):
        self.ensure_one()
        return self.env["soc.dashboard"]._ask_agent_action(_(
            "Investigate login event #%s: is it unusual for this account, and is anything suspicious "
            "around it?", self.id))

    def action_open_remote_access(self):
        self.ensure_one()
        if not self.user_id:
            raise UserError(
                _("No internal user account is linked to login '%s'.") % (self.login or _("Unknown"))
            )
        if self.user_id.sudo().share:
            raise UserError(
                _("Portal user '%s' is exempt from company network restrictions.") % (self.login or self.user_id.name)
            )

        tree_view = self.env.ref("security_soc_dashboard.view_users_remote_access_tree", raise_if_not_found=False)
        return {
            "type": "ir.actions.act_window",
            "name": _("Remote Access"),
            "res_model": "res.users",
            "view_mode": "tree",
            "views": [(tree_view.id if tree_view else False, "tree")],
            "domain": [("id", "=", self.user_id.id)],
            "context": {"create": False, "delete": False},
        }

    @classmethod
    def _soc_get_mmdb_path(cls):
        module_db = get_module_resource("security_soc_dashboard", "data", "GeoLite2-Country.mmdb")
        if module_db and os.path.isfile(module_db):
            return module_db
        system_db = config.get("geoip_database") or "/usr/share/GeoIP/GeoLite2-Country.mmdb"
        if system_db and os.path.isfile(system_db):
            return system_db
        return False

    @classmethod
    def _soc_get_geoip_reader(cls):
        db_path = cls._soc_get_mmdb_path()
        if not db_path:
            return None
        try:
            mtime = os.path.getmtime(db_path)
        except OSError:
            return None
        with _geoip_lock:
            if (
                _geoip_cache["reader"] is not None
                and _geoip_cache["path"] == db_path
                and _geoip_cache["mtime"] == mtime
            ):
                return _geoip_cache["reader"]
            old_reader = _geoip_cache["reader"]
            try:
                reader = geoip2.database.Reader(db_path)
            except Exception:
                _logger.debug("SOC: failed to open GeoIP database %s", db_path, exc_info=True)
                return None
            _geoip_cache.update(path=db_path, mtime=mtime, reader=reader)
            if old_reader is not None:
                try:
                    old_reader.close()
                except Exception:
                    pass
            return reader

    @classmethod
    def _soc_resolve_country(cls, ip_str):
        if not ip_str:
            return "Unknown"
        try:
            ip_obj = ipaddress.ip_address(ip_str.strip())
            if getattr(ip_obj, "ipv4_mapped", None):
                ip_obj = ip_obj.ipv4_mapped
        except ValueError:
            return "Unknown"

        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
            return "Local / Private Network"

        if geoip2 is None:
            return "Unknown"

        reader = cls._soc_get_geoip_reader()
        if reader is None:
            return "Unknown"

        try:
            response = reader.country(str(ip_obj))
            return response.country.name or response.registered_country.name or "Unknown"
        except geoip2.errors.AddressNotFoundError:
            return "Unknown"
        except Exception:
            _logger.debug("SOC: GeoIP lookup failed for %s", ip_str, exc_info=True)
            return "Unknown"

    def _compute_ip_ban_count(self):
        Ban = self.env["fail2ban.ban"]
        counts = {}
        ips = [ip for ip in set(self.mapped("ip")) if ip]
        if ips:
            for ip, count in Ban._read_group([("ip", "in", ips)], ["ip"], ["__count"]):
                counts[ip] = count
        for event in self:
            event.ip_ban_count = counts.get(event.ip, 0)