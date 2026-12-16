from odoo.addons.base.models.res_partner import _tz_get
from odoo import _, api, fields, models
from odoo.exceptions import UserError, ValidationError
from odoo.http import request


class ResConfigSettings(models.TransientModel):
    _inherit = "res.config.settings"

    soc_enforce_company_network = fields.Boolean(
        string="Enforce Company Network Restriction",
        default=True,
        help="When enabled, employees can only log in from the allowed company IP addresses below unless they have an active Temporary Remote Access pass.",
    )
    soc_company_networks = fields.Char(
        string="Allowed Company Networks (IPs / CIDR)",
        default="127.0.0.1,172.16.0.0/12",
        help="Comma-separated list of trusted office IP addresses or CIDR ranges (for example: 203.0.113.10, 192.168.1.0/24).",
    )
    soc_notification_cooldown_minutes = fields.Integer(
        string="Blocked Login Alert Cooldown (Minutes)",
        default=60,
        help="Minimum minutes between duplicate clock-icon reminders for the same user and IP address. Set to 0 to notify on every attempt.",
    )
    soc_block_jail = fields.Char(
        string="Fail2ban Jail Name",
        default="odoo-login",
        help="Name of the Fail2ban jail used when banning attacker IP addresses from the SOC dashboard.",
    )
    soc_ban_lookback_days = fields.Integer(
        string="Recent Ban Lookback (Days)",
        default=7,
        help="Number of past days checked to correlate a login IP address with previous Fail2ban bans.",
    )
    soc_new_ip_lookback_days = fields.Integer(
        string="Known IP History (Days)",
        default=30,
        help="Number of past days of login history checked before flagging a user's login as coming from a new IP address.",
    )
    soc_followup_minutes = fields.Integer(
        string="Post-Login Correlation Window (Minutes)",
        default=60,
        help="Minutes after a suspicious login during which sensitive record changes or deletions are linked to that login alert.",
    )
    soc_mass_delete_threshold = fields.Integer(
        string="Mass Deletion Threshold (Records)",
        default=20,
        help="Number of deleted sensitive records within the time window required to trigger a mass-deletion alert.",
    )
    soc_mass_delete_window_minutes = fields.Integer(
        string="Mass Deletion Time Window (Minutes)",
        default=10,
        help="Time window in minutes used to count rapid deletions for the mass-deletion alert rule.",
    )
    soc_sensitive_models = fields.Char(
        string="Monitored Sensitive Models",
        default="res.users,res.groups,res.partner,res.partner.bank,account.move,account.payment,hr.employee,ir.rule,ir.model.access,ir.config_parameter",
        help="Comma-separated list of technical Odoo model names watched for sensitive edits and deletions.",
    )
    soc_agent_enabled = fields.Boolean(
        string="Enable SOC Agent",
        default=False,
        help="Shows the AI assistant panel on the Security Operations dashboard. Questions and the security "
             "data the agent reads (IPs, logins, audit entries) are sent to Google Gemini. On the free tier "
             "Google may use that data to improve its products: suitable for a lab, not for production data.",
    )
    soc_agent_api_key = fields.Char(
        string="Gemini API Key",
        help="API key from Google AI Studio. Stored as a system parameter visible only to SOC Managers.",
    )
    soc_agent_model = fields.Char(
        string="Gemini Model",
        default="gemini-3.5-flash",
        help="Gemini model id used by the SOC Agent, for example gemini-3.5-flash.",
    )

    # Work Hours & Overtime Settings
    soc_enforce_work_hours = fields.Boolean(
        string="Enforce Work Hours & Overtime Cutoff",
        default=True,
        help="When enabled, non-admin employees are automatically logged out outside regular work hours or on weekends unless they have active overtime approval.",
    )
    soc_work_hours_timezone = fields.Selection(
        selection="_soc_tz_get",
        string="Work Hours Timezone",
        default="UTC",
        help="Timezone used across all employees and admins to evaluate Work Start Time, Work End Time, and Weekend Access.",
    )
    soc_work_start_time = fields.Float(
        string="Work Start Time",
        default=9.0,
        help="Start of regular working hours in 24-hour HH:MM format (for example 09:00 for 9:00 AM). Access before this time requires overtime approval.",
    )
    soc_work_end_time = fields.Float(
        string="Work End Time",
        default=17.5,
        help="End of regular working hours in 24-hour HH:MM format (for example 17:30 for 5:30 PM). Any time worked outside regular hours counts as overtime.",
    )
    soc_block_weekend_access = fields.Boolean(
        string="Block Weekend Access (Sat & Sun)",
        default=True,
        help="When enabled, non-admin employees are blocked on Saturdays and Sundays unless overtime is approved, and all weekend work counts as overtime.",
    )
    soc_idle_timeout_minutes = fields.Integer(
        string="Idle Session Timeout (Minutes)",
        default=30,
        help="Maximum minutes of inactivity before an employee's open work session is closed at their Last Active timestamp and they are logged out.",
    )
    soc_activity_check_interval_minutes = fields.Integer(
        string="Activity Check Interval (Minutes)",
        default=5,
        help="Minimum minutes between database updates to an employee's Last Active timestamp while they are actively using Odoo.",
    )
    # Data Retention Settings (0 = disabled)
    soc_login_event_retention_days = fields.Integer(
        string="Login Events Retention (Days)",
        default=90,
        help="Automatically delete login event logs older than this many days. Set to 0 to disable automatic deletion.",
    )
    soc_work_session_retention_days = fields.Integer(
        string="Work Sessions Retention (Days)",
        default=180,
        help="Automatically delete closed work session records older than this many days. Set to 0 to disable automatic deletion.",
    )
    soc_audit_log_retention_days = fields.Integer(
        string="Audit Logs Retention (Days)",
        default=365,
        help="Automatically delete audit log entries older than this many days. Set to 0 to disable automatic deletion.",
    )

    @api.model
    def _soc_tz_get(self):
        return _tz_get(self)

    @staticmethod
    def _parse_int_param(raw_val, default):
        if raw_val in (False, None, ""):
            return default
        try:
            return int(raw_val)
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _parse_float_param(raw_val, default):
        if raw_val in (False, None, ""):
            return default
        try:
            return float(raw_val)
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _parse_bool_param(raw_val, default):
        if raw_val in (False, None, ""):
            return default
        if isinstance(raw_val, bool):
            return raw_val
        return str(raw_val).strip().lower() in ("1", "true", "yes", "on")

    @api.model
    def get_values(self):
        res = super().get_values()
        ICP = self.env["ir.config_parameter"].sudo()

        company_networks = ICP.get_param("security_soc_dashboard.company_networks")
        block_jail = ICP.get_param("security_soc_dashboard.block_jail")
        sensitive_models = ICP.get_param("security_soc_dashboard.sensitive_models")
        agent_model = ICP.get_param("security_soc_dashboard.agent_model")
        work_tz = ICP.get_param("security_soc_dashboard.work_hours_timezone")

        res.update(
            soc_enforce_company_network=self._parse_bool_param(
                ICP.get_param("security_soc_dashboard.enforce_company_network"), True
            ),
            soc_company_networks=(
                "127.0.0.1,172.16.0.0/12" if company_networks in (False, None) else company_networks
            ),
            soc_notification_cooldown_minutes=self._parse_int_param(
                ICP.get_param("security_soc_dashboard.notification_cooldown_minutes"), 60
            ),
            soc_block_jail="odoo-login" if block_jail in (False, None) else block_jail,
            soc_ban_lookback_days=self._parse_int_param(
                ICP.get_param("security_soc_dashboard.ban_lookback_days"), 7
            ),
            soc_new_ip_lookback_days=self._parse_int_param(
                ICP.get_param("security_soc_dashboard.new_ip_lookback_days"), 30
            ),
            soc_followup_minutes=self._parse_int_param(
                ICP.get_param("security_soc_dashboard.followup_minutes"), 60
            ),
            soc_mass_delete_threshold=self._parse_int_param(
                ICP.get_param("security_soc_dashboard.mass_delete_threshold"), 20
            ),
            soc_mass_delete_window_minutes=self._parse_int_param(
                ICP.get_param("security_soc_dashboard.mass_delete_window_minutes"), 10
            ),
            soc_sensitive_models=(
                "res.users,res.groups,res.partner,res.partner.bank,account.move,account.payment,hr.employee,ir.rule,ir.model.access,ir.config_parameter"
                if sensitive_models in (False, None)
                else sensitive_models
            ),
            soc_agent_enabled=self._parse_bool_param(
                ICP.get_param("security_soc_dashboard.agent_enabled"), False
            ),
            soc_agent_api_key=ICP.get_param("security_soc_dashboard.agent_api_key") or False,
            soc_agent_model="gemini-3.5-flash" if agent_model in (False, None) else agent_model,
            soc_enforce_work_hours=self._parse_bool_param(
                ICP.get_param("security_soc_dashboard.enforce_work_hours"), True
            ),
            soc_work_hours_timezone="UTC" if work_tz in (False, None, "") else work_tz,
            soc_work_start_time=self._parse_float_param(
                ICP.get_param("security_soc_dashboard.work_start_time"), 9.0
            ),
            soc_work_end_time=self._parse_float_param(
                ICP.get_param("security_soc_dashboard.work_end_time"), 17.5
            ),
            soc_block_weekend_access=self._parse_bool_param(
                ICP.get_param("security_soc_dashboard.block_weekend_access"), True
            ),
            soc_idle_timeout_minutes=self._parse_int_param(
                ICP.get_param("security_soc_dashboard.idle_timeout_minutes"), 30
            ),
            soc_activity_check_interval_minutes=self._parse_int_param(
                ICP.get_param("security_soc_dashboard.activity_check_interval_minutes"), 5
            ),
            soc_login_event_retention_days=self._parse_int_param(
                ICP.get_param("security_soc_dashboard.login_event_retention_days"), 90
            ),
            soc_work_session_retention_days=self._parse_int_param(
                ICP.get_param("security_soc_dashboard.work_session_retention_days"), 180
            ),
            soc_audit_log_retention_days=self._parse_int_param(
                ICP.get_param("security_soc_dashboard.audit_log_retention_days"), 365
            ),
        )
        return res

    def _validate_soc_settings(self):
        for rec in self:
            if rec.soc_notification_cooldown_minutes < 0:
                raise ValidationError(_("Blocked Login Alert Cooldown (Minutes) cannot be negative (use 0 or higher)."))
            if rec.soc_ban_lookback_days < 1:
                raise ValidationError(_("Recent Ban Lookback (Days) must be at least 1."))
            if rec.soc_new_ip_lookback_days < 1:
                raise ValidationError(_("Known IP History (Days) must be at least 1."))
            if rec.soc_followup_minutes < 1:
                raise ValidationError(_("Post-Login Correlation Window (Minutes) must be at least 1."))
            if rec.soc_mass_delete_threshold < 1:
                raise ValidationError(_("Mass Deletion Threshold (Records) must be at least 1."))
            if rec.soc_mass_delete_window_minutes < 1:
                raise ValidationError(_("Mass Deletion Time Window (Minutes) must be at least 1."))
            # Blank values are stored verbatim (not dropped to defaults), so an empty jail
            # would break "Block IP" and an empty model list would silently disable monitoring.
            jail = (rec.soc_block_jail or "").strip()
            if not jail:
                raise ValidationError(_("Fail2ban Jail Name cannot be empty."))
            try:
                self.env["fail2ban.bridge"].check_jail(jail)
            except UserError as err:
                raise ValidationError(str(err)) from None
            if not (rec.soc_sensitive_models or "").strip():
                raise ValidationError(_("Monitored Sensitive Models cannot be empty."))
            if not (rec.soc_agent_model or "").strip():
                raise ValidationError(_("Gemini Model cannot be empty."))
            if rec.soc_work_start_time < 0.0 or rec.soc_work_start_time >= 24.0:
                raise ValidationError(_("Work Start Time must be between 00:00 and 23:59."))
            if rec.soc_work_end_time <= 0.0 or rec.soc_work_end_time > 24.0:
                raise ValidationError(_("Work End Time must be between 00:01 and 24:00."))
            if rec.soc_work_start_time >= rec.soc_work_end_time:
                raise ValidationError(_("Work Start Time must be earlier than Work End Time."))
            if rec.soc_idle_timeout_minutes < 1:
                raise ValidationError(_("Idle Session Timeout (Minutes) must be at least 1."))
            if rec.soc_activity_check_interval_minutes < 1:
                raise ValidationError(_("Activity Check Interval (Minutes) must be at least 1."))
            if rec.soc_activity_check_interval_minutes > rec.soc_idle_timeout_minutes:
                raise ValidationError(
                    _("Activity Check Interval (Minutes) cannot be greater than Idle Session Timeout (Minutes).")
                )

            if rec.soc_enforce_company_network and not (rec.soc_company_networks or "").strip():
                raise ValidationError(
                    _("Allowed Company Networks cannot be empty while Company Network Restriction is enabled.")
                )
            if (rec.soc_company_networks or "").strip():
                self.env["res.users"]._soc_validate_ip_list(rec.soc_company_networks)

            if rec.soc_login_event_retention_days < 0:
                raise ValidationError(_("Login Events Retention (Days) cannot be negative (use 0 to disable)."))
            if rec.soc_work_session_retention_days < 0:
                raise ValidationError(_("Work Sessions Retention (Days) cannot be negative (use 0 to disable)."))
            if rec.soc_audit_log_retention_days < 0:
                raise ValidationError(_("Audit Logs Retention (Days) cannot be negative (use 0 to disable)."))

            ip = request.httprequest.remote_addr if (request and request.httprequest) else False
            if not self.env.su and rec.soc_enforce_company_network and ip:
                Users = self.env["res.users"]
                in_company = Users._soc_ip_in_list(ip, rec.soc_company_networks)
                user = self.env.user.sudo()
                now = fields.Datetime.now()
                in_remote = (
                    user.share
                    or (
                        user.soc_temp_remote_access
                        and user.soc_allowed_remote_ip
                        and (not user.soc_remote_access_until or user.soc_remote_access_until >= now)
                        and Users._soc_ip_in_list(ip, user.soc_allowed_remote_ip)
                    )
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

    @api.constrains(
        "soc_company_networks",
        "soc_enforce_company_network",
        "soc_notification_cooldown_minutes",
        "soc_ban_lookback_days",
        "soc_new_ip_lookback_days",
        "soc_followup_minutes",
        "soc_mass_delete_threshold",
        "soc_mass_delete_window_minutes",
        "soc_block_jail",
        "soc_sensitive_models",
        "soc_agent_model",
        "soc_work_hours_timezone",
        "soc_work_start_time",
        "soc_work_end_time",
        "soc_block_weekend_access",
        "soc_idle_timeout_minutes",
        "soc_activity_check_interval_minutes",
        "soc_login_event_retention_days",
        "soc_work_session_retention_days",
        "soc_audit_log_retention_days",
    )
    def _check_soc_company_networks(self):
        self._validate_soc_settings()

    def _sync_soc_params_to_icp(self):
        self._validate_soc_settings()
        ICP = self.env["ir.config_parameter"].sudo()
        old_tz = ICP.get_param("security_soc_dashboard.work_hours_timezone", "UTC")
        old_work_start = ICP.get_param("security_soc_dashboard.work_start_time", "9.0")
        old_work_end = ICP.get_param("security_soc_dashboard.work_end_time", "17.5")
        old_weekend = ICP.get_param("security_soc_dashboard.block_weekend_access", "True")

        for rec in self:
            ICP.set_param(
                "security_soc_dashboard.enforce_company_network",
                "True" if rec.soc_enforce_company_network else "False",
            )
            ICP.set_param(
                "security_soc_dashboard.company_networks",
                (rec.soc_company_networks or "").strip(),
            )
            ICP.set_param(
                "security_soc_dashboard.notification_cooldown_minutes",
                str(int(rec.soc_notification_cooldown_minutes)),
            )
            ICP.set_param(
                "security_soc_dashboard.block_jail",
                (rec.soc_block_jail or "").strip(),
            )
            ICP.set_param(
                "security_soc_dashboard.ban_lookback_days",
                str(int(rec.soc_ban_lookback_days)),
            )
            ICP.set_param(
                "security_soc_dashboard.new_ip_lookback_days",
                str(int(rec.soc_new_ip_lookback_days)),
            )
            ICP.set_param(
                "security_soc_dashboard.followup_minutes",
                str(int(rec.soc_followup_minutes)),
            )
            ICP.set_param(
                "security_soc_dashboard.mass_delete_threshold",
                str(int(rec.soc_mass_delete_threshold)),
            )
            ICP.set_param(
                "security_soc_dashboard.mass_delete_window_minutes",
                str(int(rec.soc_mass_delete_window_minutes)),
            )
            ICP.set_param(
                "security_soc_dashboard.sensitive_models",
                (rec.soc_sensitive_models or "").strip(),
            )
            ICP.set_param(
                "security_soc_dashboard.agent_enabled",
                "True" if rec.soc_agent_enabled else "False",
            )
            ICP.set_param("security_soc_dashboard.agent_api_key", (rec.soc_agent_api_key or "").strip())
            ICP.set_param("security_soc_dashboard.agent_model", (rec.soc_agent_model or "").strip())
            ICP.set_param(
                "security_soc_dashboard.enforce_work_hours",
                "True" if rec.soc_enforce_work_hours else "False",
            )

            ICP.set_param(
                "security_soc_dashboard.login_event_retention_days",
                str(int(rec.soc_login_event_retention_days)),
            )
            ICP.set_param(
                "security_soc_dashboard.work_session_retention_days",
                str(int(rec.soc_work_session_retention_days)),
            )
            ICP.set_param(
                "security_soc_dashboard.audit_log_retention_days",
                str(int(rec.soc_audit_log_retention_days)),
            )
            new_tz = rec.soc_work_hours_timezone or "UTC"
            new_work_start = str(round(float(rec.soc_work_start_time), 4))
            new_work_end = str(round(float(rec.soc_work_end_time), 4))
            new_weekend = "True" if rec.soc_block_weekend_access else "False"

            ICP.set_param("security_soc_dashboard.work_hours_timezone", new_tz)
            ICP.set_param("security_soc_dashboard.work_start_time", new_work_start)
            ICP.set_param("security_soc_dashboard.work_end_time", new_work_end)
            ICP.set_param("security_soc_dashboard.block_weekend_access", new_weekend)
            ICP.set_param(
                "security_soc_dashboard.idle_timeout_minutes",
                str(int(rec.soc_idle_timeout_minutes)),
            )
            ICP.set_param(
                "security_soc_dashboard.activity_check_interval_minutes",
                str(int(rec.soc_activity_check_interval_minutes)),
            )

            cron = self.env.ref("security_soc_dashboard.ir_cron_soc_close_idle_sessions", raise_if_not_found=False)
            if cron:
                cron.sudo().write({
                    "interval_number": int(rec.soc_activity_check_interval_minutes),
                    "interval_type": "minutes",
                })

            if (
                str(old_tz) != new_tz
                or str(old_work_start) != new_work_start
                or str(old_work_end) != new_work_end
                or str(old_weekend) != new_weekend
            ):
                all_sessions = self.env["soc.work.session"].sudo().search([])
                all_sessions._compute_session_date()
                all_sessions._compute_hours()

    def set_values(self):
        res = super().set_values()
        if (
            self.env.su
            or self.env.user.has_group("security_soc_dashboard.group_soc_manager")
            or self.env.user.has_group("base.group_system")
        ):
            self._sync_soc_params_to_icp()
        return res


class IrConfigParameter(models.Model):
    _inherit = "ir.config_parameter"

    @api.constrains("key", "value")
    def _check_soc_company_networks_param(self):
        for param in self:
            if param.key == "security_soc_dashboard.company_networks" and param.value:
                self.env["res.users"]._soc_validate_ip_list(param.value)
