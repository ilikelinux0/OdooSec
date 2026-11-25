import ipaddress
import logging

from odoo import SUPERUSER_ID, _, api, fields, models
from odoo.exceptions import AccessDenied, AccessError, ValidationError
from odoo.http import request

_logger = logging.getLogger(__name__)

REMOTE_ACCESS_FIELDS = {
    "soc_temp_remote_access",
    "soc_allowed_remote_ip",
    "soc_remote_access_until",
}


class ResUsers(models.Model):
    _inherit = "res.users"

    soc_temp_remote_access = fields.Boolean(
        string="Temporary Remote Access",
        default=False,
        help="Allow this user to log in from outside the company network until the expiration time.",
    )
    soc_allowed_remote_ip = fields.Char(
        string="Allowed Remote IP",
        help="Public IPv4/IPv6 address (or CIDR range) of the employee's home router or VPN.",
    )
    soc_remote_access_until = fields.Datetime(
        string="Access Expires At",
        help="Date and time when temporary remote access automatically ends.",
    )
    soc_remote_access_status = fields.Selection(
        [("off", "Off"), ("active", "Active"), ("expired", "Expired")],
        string="Remote Status",
        compute="_compute_soc_remote_access_status",
    )
    soc_can_edit_remote = fields.Boolean(
        compute="_compute_soc_can_edit_remote",
    )

    def _compute_soc_can_edit_remote(self):
        is_manager = self.env.user.has_group("security_soc_dashboard.group_soc_manager")
        for user in self:
            user.soc_can_edit_remote = is_manager

    @api.depends("soc_temp_remote_access", "soc_allowed_remote_ip", "soc_remote_access_until")
    def _compute_soc_remote_access_status(self):
        now = fields.Datetime.now()
        for user in self:
            if not user.soc_temp_remote_access:
                user.soc_remote_access_status = "off"
            elif user.soc_remote_access_until and user.soc_remote_access_until < now:
                user.soc_remote_access_status = "expired"
            else:
                user.soc_remote_access_status = "active"

    @api.constrains("soc_allowed_remote_ip")
    def _check_soc_allowed_remote_ip(self):
        for user in self:
            if user.soc_allowed_remote_ip:
                self._soc_validate_ip_list(user.soc_allowed_remote_ip)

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
        if REMOTE_ACCESS_FIELDS.intersection(vals):
            if not self.env.su and not self.env.user.has_group("security_soc_dashboard.group_soc_manager"):
                raise AccessError(_("Only a SOC Manager can modify temporary remote access settings."))
            if set(vals).issubset(REMOTE_ACCESS_FIELDS):
                res = super(ResUsers, self.sudo()).write(vals)
                self._soc_prevent_self_lockout()
                return res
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

        ip = request.httprequest.remote_addr if request else False
        if ip and not cls._soc_check_network_access(uid, ip):
            cls._soc_log_event(
                db, login, user_id=uid,
                status="blocked", reason="outside_network",
            )
            raise AccessDenied(_("Access denied: logins are restricted to the company network."))

        cls._soc_log_event(
            db, login, user_id=uid,
            status="allowed", reason="authenticated",
        )
        return uid

    @classmethod
    def _soc_check_network_access(cls, uid, ip, env=None):
        def _evaluate(target_env):
            enforce = target_env["ir.config_parameter"].sudo().get_param(
                "security_soc_dashboard.enforce_company_network", "True"
            )
            if str(enforce).lower() not in ("1", "true", "yes"):
                return True

            company_nets = target_env["ir.config_parameter"].sudo().get_param(
                "security_soc_dashboard.company_networks", ""
            )
            if cls._soc_ip_in_list(ip, company_nets):
                return True

            user = target_env["res.users"].sudo().browse(uid).exists()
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
        if request:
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