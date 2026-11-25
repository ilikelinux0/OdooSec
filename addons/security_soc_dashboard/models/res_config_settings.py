from odoo import _, api, fields, models
from odoo.exceptions import ValidationError
from odoo.http import request


class ResConfigSettings(models.TransientModel):
    _inherit = "res.config.settings"

    soc_enforce_company_network = fields.Boolean(
        string="Enforce Company Network Restriction",
        config_parameter="security_soc_dashboard.enforce_company_network",
        default=True,
        help="When enabled, employees can only log in from the allowed company IP addresses below unless they have an active Temporary Remote Access pass.",
    )
    soc_company_networks = fields.Char(
        string="Allowed Company Networks (IPs / CIDR)",
        config_parameter="security_soc_dashboard.company_networks",
        default="127.0.0.1,172.16.0.0/12",
        help="Comma-separated list of trusted office IP addresses or CIDR ranges (for example: 203.0.113.10, 192.168.1.0/24).",
    )
    soc_notification_cooldown_minutes = fields.Integer(
        string="Blocked Login Alert Cooldown (Minutes)",
        config_parameter="security_soc_dashboard.notification_cooldown_minutes",
        default=60,
        help="Minimum minutes between duplicate clock-icon reminders for the same user and IP address. Set to 0 to notify on every attempt.",
    )
    soc_block_jail = fields.Char(
        string="Fail2ban Jail Name",
        config_parameter="security_soc_dashboard.block_jail",
        default="odoo-login",
        help="Name of the Fail2ban jail used when banning attacker IP addresses from the SOC dashboard.",
    )
    soc_ban_lookback_days = fields.Integer(
        string="Recent Ban Lookback (Days)",
        config_parameter="security_soc_dashboard.ban_lookback_days",
        default=7,
        help="Number of past days checked to correlate a login IP address with previous Fail2ban bans.",
    )
    soc_new_ip_lookback_days = fields.Integer(
        string="Known IP History (Days)",
        config_parameter="security_soc_dashboard.new_ip_lookback_days",
        default=30,
        help="Number of past days of login history checked before flagging a user's login as coming from a new IP address.",
    )
    soc_followup_minutes = fields.Integer(
        string="Post-Login Correlation Window (Minutes)",
        config_parameter="security_soc_dashboard.followup_minutes",
        default=60,
        help="Minutes after a suspicious login during which sensitive record changes or deletions are linked to that login alert.",
    )
    soc_mass_delete_threshold = fields.Integer(
        string="Mass Deletion Threshold (Records)",
        config_parameter="security_soc_dashboard.mass_delete_threshold",
        default=20,
        help="Number of deleted sensitive records within the time window required to trigger a mass-deletion alert.",
    )
    soc_mass_delete_window_minutes = fields.Integer(
        string="Mass Deletion Time Window (Minutes)",
        config_parameter="security_soc_dashboard.mass_delete_window_minutes",
        default=10,
        help="Time window in minutes used to count rapid deletions for the mass-deletion alert rule.",
    )
    soc_sensitive_models = fields.Char(
        string="Monitored Sensitive Models",
        config_parameter="security_soc_dashboard.sensitive_models",
        default="res.users,res.groups,res.partner,res.partner.bank,account.move,account.payment,hr.employee,ir.rule,ir.model.access,ir.config_parameter",
        help="Comma-separated list of technical Odoo model names watched for sensitive edits and deletions.",
    )

    @api.constrains("soc_company_networks", "soc_enforce_company_network")
    def _check_soc_company_networks(self):
        for rec in self:
            if rec.soc_enforce_company_network and not (rec.soc_company_networks or "").strip():
                raise ValidationError(
                    _("Allowed Company Networks cannot be empty while Company Network Restriction is enabled.")
                )
            if rec.soc_company_networks:
                self.env["res.users"]._soc_validate_ip_list(rec.soc_company_networks)

            ip = request.httprequest.remote_addr if (request and request.httprequest) else False
            if rec.soc_enforce_company_network and ip:
                Users = self.env["res.users"]
                in_company = Users._soc_ip_in_list(ip, rec.soc_company_networks)
                user = self.env.user
                now = fields.Datetime.now()
                in_remote = (
                    user.soc_temp_remote_access
                    and user.soc_allowed_remote_ip
                    and (not user.soc_remote_access_until or user.soc_remote_access_until >= now)
                    and Users._soc_ip_in_list(ip, user.soc_allowed_remote_ip)
                )
                if not in_company and not in_remote:
                    raise ValidationError(
                        _(
                            "Anti-lockout protection: your current IP address (%s) is not included in "
                            "Allowed Company Networks and you do not have an active Temporary Remote Access pass. "
                            "Add your IP or grant yourself temporary remote access first so you are not locked out."
                        )
                        % ip
                    )

    def set_values(self):
        self._check_soc_company_networks()
        return super().set_values()


class IrConfigParameter(models.Model):
    _inherit = "ir.config_parameter"

    @api.constrains("key", "value")
    def _check_soc_company_networks_param(self):
        for param in self:
            if param.key == "security_soc_dashboard.company_networks" and param.value:
                self.env["res.users"]._soc_validate_ip_list(param.value)