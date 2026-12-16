from datetime import datetime, time, timedelta
import ipaddress
import logging

import pytz

from odoo import SUPERUSER_ID, _, api, fields, models
from odoo.exceptions import AccessDenied, AccessError, ValidationError
from odoo.http import request
from odoo.osv import expression

_logger = logging.getLogger(__name__)

REMOTE_ACCESS_FIELDS = {
    "soc_temp_remote_access",
    "soc_allowed_remote_ip",
    "soc_remote_access_until",
}

OVERTIME_FIELDS = {
    "soc_overtime_allowed",
    "soc_overtime_hours",
    "soc_overtime_until",
}


class ResUsers(models.Model):
    _inherit = "res.users"

    soc_temp_remote_access = fields.Boolean(
        string="Temporary Remote Access",
        default=False,
        groups="security_soc_dashboard.group_soc_analyst",
        help="Allow this user to log in from outside the company network until the expiration time.",
    )
    soc_allowed_remote_ip = fields.Char(
        string="Allowed Remote IP",
        groups="security_soc_dashboard.group_soc_analyst",
        help="Public IPv4/IPv6 address (or CIDR range) of the employee's home router or VPN.",
    )
    soc_remote_access_until = fields.Datetime(
        string="Access Expires At",
        groups="security_soc_dashboard.group_soc_analyst",
        help="Date and time when temporary remote access automatically ends.",
    )
    soc_remote_access_status = fields.Selection(
        [("off", "Off"), ("active", "Active"), ("expired", "Expired")],
        string="Remote Status",
        groups="security_soc_dashboard.group_soc_analyst",
        compute="_compute_soc_remote_access_status",
        # Not stored: "expired" depends on the current time, so a stored value would go stale.
        search="_search_soc_remote_access_status",
    )
    soc_can_edit_remote = fields.Boolean(
        groups="security_soc_dashboard.group_soc_analyst",
        compute="_compute_soc_can_edit_remote",
    )

    # Overtime Approval Fields
    soc_overtime_allowed = fields.Boolean(
        string="Allow Overtime",
        default=False,
        help="Allow this employee to work after the configured Work End Time.",
    )
    soc_overtime_hours = fields.Float(
        string="Approved Overtime (Hours)",
        default=0.0,
        help="Number of overtime hours approved for this employee (HH:MM).",
    )
    soc_overtime_until = fields.Datetime(
        string="Overtime Valid Until",
        help="Timestamp when this employee's overtime permission automatically expires.",
    )
    soc_overtime_status = fields.Selection(
        [("off", "Off"), ("active", "Active"), ("expired", "Expired")],
        string="Overtime Status",
        compute="_compute_soc_overtime_status",
    )

    def _compute_soc_can_edit_remote(self):
        is_manager = self.env.user.has_group("security_soc_dashboard.group_soc_manager")
        for user in self:
            user.soc_can_edit_remote = is_manager

    @api.depends("soc_temp_remote_access", "soc_allowed_remote_ip", "soc_remote_access_until")
    def _compute_soc_remote_access_status(self):
        now = fields.Datetime.now()
        for user in self:
            if not user.soc_temp_remote_access or not (user.soc_allowed_remote_ip or "").strip():
                user.soc_remote_access_status = "off"
            elif user.soc_remote_access_until and user.soc_remote_access_until < now:
                user.soc_remote_access_status = "expired"
            else:
                user.soc_remote_access_status = "active"

    @api.model
    def _search_soc_remote_access_status(self, operator, value):
        all_states = {"off", "active", "expired"}
        if operator == "=":
            wanted = {value} & all_states
        elif operator == "!=":
            wanted = all_states - {value}
        elif operator == "in":
            wanted = set(value or ()) & all_states
        elif operator == "not in":
            wanted = all_states - set(value or ())
        else:
            return expression.FALSE_DOMAIN

        if not wanted:
            return expression.FALSE_DOMAIN
        if wanted == all_states:
            return expression.TRUE_DOMAIN

        now = fields.Datetime.now()
        state_domains = {
            "active": [
                ("soc_temp_remote_access", "=", True),
                ("soc_allowed_remote_ip", "not in", (False, "")),
                "|",
                ("soc_remote_access_until", "=", False),
                ("soc_remote_access_until", ">=", now),
            ],
            "expired": [
                ("soc_temp_remote_access", "=", True),
                ("soc_allowed_remote_ip", "not in", (False, "")),
                ("soc_remote_access_until", "!=", False),
                ("soc_remote_access_until", "<", now),
            ],
            "off": [
                "|",
                ("soc_temp_remote_access", "=", False),
                ("soc_allowed_remote_ip", "in", (False, "")),
            ],
        }
        return expression.OR([state_domains[state] for state in wanted])

    @api.depends("soc_overtime_allowed", "soc_overtime_hours", "soc_overtime_until")
    def _compute_soc_overtime_status(self):
        now = fields.Datetime.now()
        for user in self:
            if not user.soc_overtime_allowed:
                user.soc_overtime_status = "off"
            elif user.soc_overtime_until and user.soc_overtime_until < now:
                user.soc_overtime_status = "expired"
            else:
                user.soc_overtime_status = "active"

    @api.constrains("soc_overtime_hours")
    def _check_soc_overtime_hours(self):
        for user in self:
            if user.soc_overtime_hours < 0:
                raise ValidationError(_("Approved Overtime (Hours) cannot be negative."))

    @api.constrains("soc_temp_remote_access", "soc_allowed_remote_ip")
    def _check_soc_allowed_remote_ip(self):
        for user in self:
            if user.soc_temp_remote_access and not (user.soc_allowed_remote_ip or "").strip():
                raise ValidationError(
                    _("Allowed Remote IP is required when Temporary Remote Access is enabled.")
                )
            if user.soc_allowed_remote_ip:
                self._soc_validate_ip_list(user.soc_allowed_remote_ip)

    @classmethod
    def _soc_compute_overtime_expiry(cls, overtime_hours, env):
        hours = max(0.0, float(overtime_hours or 0.0))
        if hours <= 0.0:
            return False
        now_utc = fields.Datetime.now()
        WorkSession = env["soc.work.session"]
        tz = WorkSession._soc_get_company_tz()
        now_local = pytz.UTC.localize(now_utc).astimezone(tz)

        if WorkSession._soc_get_outside_reason(now_utc):
            anchor_local = now_local
        else:
            work_end_float = WorkSession._soc_get_work_end_time()
            end_hour = int(work_end_float)
            end_minute = int(round((work_end_float - end_hour) * 60))
            if end_minute >= 60:
                end_hour += 1
                end_minute = 0

            if end_hour >= 24:
                today_cutoff_local = tz.localize(
                    datetime.combine(now_local.date() + timedelta(days=1), time(0, 0))
                )
            else:
                today_cutoff_local = tz.localize(
                    datetime.combine(now_local.date(), time(hour=end_hour, minute=end_minute))
                )
            anchor_local = max(now_local, today_cutoff_local)

        expiry_local = anchor_local + timedelta(hours=hours)
        return expiry_local.astimezone(pytz.UTC).replace(tzinfo=None)

    def _soc_prepare_overtime_vals(self, vals):
        prepared = dict(vals)
        if "soc_overtime_allowed" in prepared and not prepared["soc_overtime_allowed"]:
            prepared.setdefault("soc_overtime_hours", 0.0)
            prepared.setdefault("soc_overtime_until", False)
            return prepared

        if "soc_overtime_hours" in prepared and float(prepared["soc_overtime_hours"] or 0.0) > 0.0:
            prepared.setdefault("soc_overtime_allowed", True)

        if prepared.get("soc_overtime_allowed") and float(prepared.get("soc_overtime_hours") or 0.0) <= 0.0:
            if "soc_overtime_hours" not in prepared:
                existing_hours = self[:1].soc_overtime_hours if len(self) == 1 else 0.0
                prepared["soc_overtime_hours"] = existing_hours if existing_hours > 0.0 else 1.0

        if ("soc_overtime_allowed" in prepared or "soc_overtime_hours" in prepared) and "soc_overtime_until" not in prepared:
            hours = prepared.get("soc_overtime_hours")
            if hours is None and len(self) == 1:
                hours = self.soc_overtime_hours
            if hours and float(hours) > 0.0:
                prepared["soc_overtime_until"] = self._soc_compute_overtime_expiry(hours, self.env)
        return prepared

    def _soc_prevent_self_lockout(self):
        if self.env.su:
            return
        current_user = self.env.user
        if current_user not in self:
            return
        ip = request.httprequest.remote_addr if (request and request.httprequest) else False
        if ip and not self._soc_check_network_access(current_user.id, ip, env=self.env):
            raise ValidationError(
                _(
                    "Anti-lockout protection: your current IP address (%s) is not in Allowed Company Networks. "
                    "You cannot remove, expire, or change your own temporary remote access until your IP is "
                    "added to Allowed Company Networks or network restriction is turned off."
                )
                % ip
            )

    def write(self, vals):
        if not self.env.su:
            is_soc_manager = self.env.user.has_group("security_soc_dashboard.group_soc_manager")
            if REMOTE_ACCESS_FIELDS.intersection(vals):
                if not is_soc_manager:
                    raise AccessError(_("Only a SOC Manager can modify temporary remote access settings."))
                if set(vals).issubset(REMOTE_ACCESS_FIELDS):
                    res = super(ResUsers, self.sudo()).write(vals)
                    self._soc_prevent_self_lockout()
                    return res
            if OVERTIME_FIELDS.intersection(vals) and not is_soc_manager:
                raise AccessError(_("Only a SOC Manager can modify overtime permissions."))
            if is_soc_manager and not self.env.user.has_group("base.group_erp_manager"):
                other = set(vals) - REMOTE_ACCESS_FIELDS - OVERTIME_FIELDS
                if other:
                    allowed_self = set(self.SELF_WRITEABLE_FIELDS)
                    if self != self.env.user or not other.issubset(allowed_self):
                        raise AccessError(
                            _("SOC Managers without Access Rights privileges can only modify temporary remote "
                              "access and overtime settings on users.")
                        )

        if OVERTIME_FIELDS.intersection(vals):
            vals = self._soc_prepare_overtime_vals(vals)
            if set(vals).issubset(OVERTIME_FIELDS):
                return super(ResUsers, self.sudo()).write(vals)

        res = super().write(vals)
        if REMOTE_ACCESS_FIELDS.intersection(vals):
            self._soc_prevent_self_lockout()
        return res

    def action_revoke_remote_access(self):
        if not self.env.user.has_group("security_soc_dashboard.group_soc_manager"):
            raise AccessError(_("Only a SOC Manager can revoke temporary remote access."))
        self.sudo().write({
            "soc_temp_remote_access": False,
            "soc_allowed_remote_ip": False,
            "soc_remote_access_until": False,
        })
        self._soc_prevent_self_lockout()

    def action_revoke_overtime(self):
        if not self.env.user.has_group("security_soc_dashboard.group_soc_manager"):
            raise AccessError(_("Only a SOC Manager can revoke overtime permissions."))
        self.sudo().write({
            "soc_overtime_allowed": False,
            "soc_overtime_hours": 0.0,
            "soc_overtime_until": False,
        })

    @classmethod
    def _login(cls, db, login, password, user_agent_env):
        try:
            uid = super()._login(db, login, password, user_agent_env)
        except AccessDenied:
            cls._soc_log_event(
                db, login, user_id=False,
                status="blocked", reason="invalid_credentials",
            )
            raise

        ip = request.httprequest.remote_addr if (request and request.httprequest) else False
        if ip and not cls._soc_check_network_access(uid, ip):
            cls._soc_log_event(
                db, login, user_id=uid,
                status="blocked", reason="outside_network",
            )
            raise AccessDenied(_("Access denied: logins are restricted to the company network."))

        work_denial = cls._soc_get_work_hours_denial_reason(uid)
        if work_denial:
            cls._soc_log_event(
                db, login, user_id=uid,
                status="blocked",
                reason=("outside_weekend" if work_denial == "weekend" else "outside_work_hours"),
            )
            if work_denial == "weekend":
                raise AccessDenied(
                    _("Access denied: weekend access is restricted. Overtime approval is required to log in on weekends.")
                )
            raise AccessDenied(
                _("Access denied: outside regular work hours. Overtime approval is required to log in.")
            )

        cls._soc_log_event(
            db, login, user_id=uid,
            status="allowed", reason="authenticated",
        )
        cls._soc_open_work_session(uid)
        return uid

    @classmethod
    def _soc_open_work_session(cls, uid):
        try:
            with cls.pool.cursor() as cr:
                env = api.Environment(cr, SUPERUSER_ID, {})
                env["soc.work.session"]._soc_start_session(uid, force_new=True)
                cr.commit()
        except Exception:
            _logger.exception("SOC: could not start work session for uid %s", uid)

    @classmethod
    def _soc_is_work_hours_exempt(cls, user):
        if not user or user.id == SUPERUSER_ID or user.share:
            return True
        return (
            user.has_group("base.group_system")
            or user.has_group("security_soc_dashboard.group_soc_manager")
        )

    @classmethod
    def _soc_get_work_hours_denial_reason(cls, uid, env=None):
        def _evaluate(target_env):
            if not uid or uid == SUPERUSER_ID:
                return False
            WorkSession = target_env["soc.work.session"]
            if not WorkSession._soc_is_work_hours_enforced():
                return False

            user = target_env["res.users"].sudo().browse(uid).exists()
            if cls._soc_is_work_hours_exempt(user):
                return False

            now = fields.Datetime.now()
            outside_reason = WorkSession._soc_get_outside_reason(now)
            if not outside_reason:
                return False

            if user.soc_overtime_allowed and user.soc_overtime_until and user.soc_overtime_until >= now:
                return False

            return outside_reason

        if env is not None:
            return _evaluate(env)

        with cls.pool.cursor() as cr:
            new_env = api.Environment(cr, SUPERUSER_ID, {})
            return _evaluate(new_env)

    @classmethod
    def _soc_check_work_hours_access(cls, uid, env=None):
        return not bool(cls._soc_get_work_hours_denial_reason(uid, env=env))

    @classmethod
    def _soc_check_network_access(cls, uid, ip, env=None):
        def _evaluate(target_env):
            enforce = target_env["ir.config_parameter"].sudo().get_param(
                "security_soc_dashboard.enforce_company_network", "True"
            )
            if str(enforce).strip().lower() not in ("1", "true", "yes", "on"):
                return True

            user = target_env["res.users"].sudo().browse(uid).exists()
            if user and user.share:
                return True

            company_nets = target_env["ir.config_parameter"].sudo().get_param(
                "security_soc_dashboard.company_networks", ""
            )
            if cls._soc_ip_in_list(ip, company_nets):
                return True

            if user and user.soc_temp_remote_access and user.soc_allowed_remote_ip:
                now = fields.Datetime.now()
                not_expired = not user.soc_remote_access_until or user.soc_remote_access_until >= now
                if not_expired and cls._soc_ip_in_list(ip, user.soc_allowed_remote_ip):
                    return True
            return False

        if env is not None:
            return _evaluate(env)

        with cls.pool.cursor() as cr:
            new_env = api.Environment(cr, SUPERUSER_ID, {})
            return _evaluate(new_env)

    @staticmethod
    def _soc_validate_ip_list(allowed_str):
        if not allowed_str:
            return
        for raw_entry in allowed_str.split(","):
            entry = raw_entry.strip()
            if not entry:
                raise ValidationError(
                    _("Empty IP entry found. Remove extra commas from '%s'.") % allowed_str
                )
            try:
                ipaddress.ip_network(entry, strict=False)
            except ValueError:
                raise ValidationError(
                    _(
                        "Invalid IP address or CIDR range: '%s'.\n"
                        "Enter valid IPv4/IPv6 addresses or CIDR blocks separated by commas "
                        "(for example: 203.0.113.10, 192.168.1.0/24)."
                    )
                    % entry
                )

    @staticmethod
    def _soc_ip_in_list(ip_str, allowed_str):
        if not ip_str or not allowed_str:
            return False
        try:
            client_ip = ipaddress.ip_address(ip_str.strip())
            if getattr(client_ip, "ipv4_mapped", None):
                client_ip = client_ip.ipv4_mapped
        except ValueError:
            return False

        for entry in allowed_str.split(","):
            entry = entry.strip()
            if not entry:
                continue
            try:
                if client_ip in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                _logger.warning("SOC: ignoring invalid IP/CIDR entry '%s'", entry)
        return False

    @classmethod
    def _soc_log_event(cls, db, login, user_id=False, status="allowed", reason="authenticated"):
        ip = user_agent = False
        if request and request.httprequest:
            ip = request.httprequest.remote_addr or False
            agent = request.httprequest.user_agent
            user_agent = (agent.string or "")[:255] if agent else False
        try:
            with cls.pool.cursor() as cr:
                env = api.Environment(cr, SUPERUSER_ID, {})
                if not user_id and login:
                    matched_user = env["res.users"].search([("login", "=", login)], limit=1)
                    user_id = matched_user.id if matched_user else False
                env["soc.login.event"].create({
                    "user_id": user_id,
                    "login": login,
                    "ip": ip,
                    "user_agent": user_agent,
                    "status": status,
                    "reason": reason,
                })
                cr.commit()
        except Exception:
            _logger.exception("SOC: could not record login event for %s", login)
