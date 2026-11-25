from datetime import timedelta
import ipaddress
import logging
import os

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
        cooldown_minutes = int(
            self.env["ir.config_parameter"].sudo().get_param(
                "security_soc_dashboard.notification_cooldown_minutes", "60"
            ) or 0
        )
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

    def action_open_remote_access(self):
        self.ensure_one()
        if not self.user_id:
            raise UserError(
                _("No internal user account is linked to login '%s'.") % (self.login or _("Unknown"))
            )

        if self.env.user.has_group("security_soc_dashboard.group_soc_manager"):
            vals = {}
            if self.ip:
                try:
                    self.env["res.users"]._soc_validate_ip_list(self.ip)
                    vals["soc_allowed_remote_ip"] = self.ip
                except Exception:
                    pass
            now = fields.Datetime.now()
            is_currently_active = (
                self.user_id.soc_temp_remote_access
                and (not self.user_id.soc_remote_access_until or self.user_id.soc_remote_access_until >= now)
            )
            if not is_currently_active:
                vals["soc_temp_remote_access"] = False
                vals["soc_remote_access_until"] = False
            if vals:
                self.user_id.sudo().write(vals)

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
    def _soc_resolve_country(cls, ip_str):
        if not ip_str:
            return "Unknown"
        try:
            ip_obj = ipaddress.ip_address(ip_str.strip())
        except ValueError:
            return "Unknown"

        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
            return "Local / Private Network"

        if geoip2 is None:
            return "Unknown"

        db_path = cls._soc_get_mmdb_path()
        if not db_path:
            return "Unknown"

        try:
            with geoip2.database.Reader(db_path) as reader:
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