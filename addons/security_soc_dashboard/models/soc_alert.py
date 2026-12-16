"""Correlation engine and the alerts it produces.

Rules (all thresholds are system parameters, see data/soc_config_data.xml):

  banned_ip_login          A password was accepted from an address Fail2ban
                           banned in the previous N days (any jail: an SSH
                           brute-forcer that then logs into Odoo counts).
  targeted_account_new_ip  Fail2ban saw failed logins for account X, and X then
                           logged in from an address it hasn't used recently.
  mass_deletion            One user deleted many sensitive records in a short
                           window.

Follow-up: login alerts are escalated to critical, with the audit log entries
attached, if the same user changes sensitive records shortly afterwards.
"""
import logging
from collections import defaultdict
from datetime import timedelta

from odoo import Command, _, api, fields, models
from odoo.exceptions import AccessError, UserError

_logger = logging.getLogger(__name__)
CORRELATE_LOCK_ID = 46_206_002  # advisory lock; distinct from fail2ban_logger's 46_206_001

PARAM = "security_soc_dashboard."
DEFAULT_SENSITIVE_MODELS = (
    "res.users,res.groups,res.partner,res.partner.bank,account.move,account.payment,"
    "hr.employee,ir.rule,ir.model.access,ir.config_parameter"
)
WATCHED_METHODS = ("create", "write", "unlink")
SEVERITIES = [("low", "Low"), ("medium", "Medium"), ("high", "High"), ("critical", "Critical")]
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
RULES = [
    ("banned_ip_login", "Login from a banned address"),
    ("targeted_account_new_ip", "Attacked account, login from a new address"),
    ("mass_deletion", "Mass deletion of sensitive records"),
]
LOGIN_RULES = ("banned_ip_login", "targeted_account_new_ip")


class SocAlert(models.Model):
    _name = "soc.alert"
    _description = "Security alert"
    _order = "priority desc, event_time desc, id desc"

    name = fields.Char(required=True, readonly=True)
    rule = fields.Selection(RULES, required=True, index=True, readonly=True)
    severity = fields.Selection(SEVERITIES, required=True, default="medium", readonly=True)
    priority = fields.Integer(compute="_compute_priority", store=True)
    state = fields.Selection(
        [("new", "New"), ("acknowledged", "Acknowledged"), ("closed", "Closed")],
        required=True, default="new", index=True,
    )
    event_time = fields.Datetime("When", required=True, index=True, readonly=True)
    user_id = fields.Many2one("res.users", string="User", index=True, ondelete="set null", readonly=True)
    ip = fields.Char("IP address", index=True, readonly=True)
    description = fields.Text(readonly=True)
    ban_ids = fields.Many2many("fail2ban.ban", "soc_alert_fail2ban_ban_rel", string="Related bans", readonly=True)
    login_event_ids = fields.Many2many("soc.login.event", "soc_alert_login_event_rel", string="Logins", readonly=True)
    audit_log_ids = fields.Many2many("auditlog.log", "soc_alert_auditlog_log_rel", string="Audit log entries", readonly=True)
    dedup_key = fields.Char(required=True, index=True, readonly=True, copy=False)
    handled_by_id = fields.Many2one("res.users", string="Handled by", readonly=True)
    handled_at = fields.Datetime(readonly=True)

    _sql_constraints = [("dedup_key_unique", "unique(dedup_key)", "This alert already exists.")]

    @api.depends("severity")
    def _compute_priority(self):
        for alert in self:
            alert.priority = SEVERITY_RANK.get(alert.severity, 0)

    # ------------------------------------------------------------------
    # Settings
    # ------------------------------------------------------------------
    @api.model
    def _param_int(self, key, default):
        try:
            return int(self.env["ir.config_parameter"].sudo().get_param(PARAM + key, default))
        except (TypeError, ValueError):
            return default

    @api.model
    def _sensitive_models(self):
        raw = self.env["ir.config_parameter"].sudo().get_param(PARAM + "sensitive_models", DEFAULT_SENSITIVE_MODELS)
        return [name.strip() for name in (raw or "").split(",") if name.strip()]

    @api.model
    def _sensitive_model_ids(self):
        # Resolved with sudo: SOC analysts have no read access on ir.model, so a
        # ("model_id.model", ...) join would raise AccessError on their dashboard.
        return self.env["ir.model"].sudo().search([("model", "in", self._sensitive_models())]).ids

    @api.model
    def _sensitive_change_domain(self):
        return [("method", "in", list(WATCHED_METHODS)), ("model_id", "in", self._sensitive_model_ids())]

    # ------------------------------------------------------------------
    # Analyst actions
    # ------------------------------------------------------------------
    def action_acknowledge(self):
        self.filtered(lambda a: a.state == "new").write({
            "state": "acknowledged", "handled_by_id": self.env.uid, "handled_at": fields.Datetime.now(),
        })
        return True

    def action_close(self):
        self.filtered(lambda a: a.state != "closed").write({
            "state": "closed", "handled_by_id": self.env.uid, "handled_at": fields.Datetime.now(),
        })
        return True

    def action_reopen(self):
        self.write({"state": "new", "handled_by_id": False, "handled_at": False})
        return True

    def action_block_ip(self):
        if not self.env.user.has_group("fail2ban_logger.group_fail2ban_manager"):
            raise AccessError(_("Only Fail2ban managers can block addresses."))
        bridge = self.env["fail2ban.bridge"]
        jail = bridge.check_jail(
            self.env["ir.config_parameter"].sudo().get_param(PARAM + "block_jail", "odoo-login")
        )
        ips = sorted({alert.ip for alert in self if alert.ip})
        if not ips:
            raise UserError(_("None of the selected alerts have an IP address to block."))
        for ip in ips:
            bridge.run_helper("ban", jail, bridge.normalize_ip(ip))
        return {
            "type": "ir.actions.client",
            "tag": "display_notification",
            "params": {
                "title": _("Blocked"),
                "message": _("Fail2ban jail %(jail)s now blocks: %(ips)s", jail=jail, ips=", ".join(ips)),
                "type": "warning",
            },
        }

    def action_ask_agent(self):
        self.ensure_one()
        return self.env["soc.dashboard"]._ask_agent_action(_(
            "Investigate alert #%s: is it a real threat, and what should we do about it?", self.id))

    def action_view_user_activity(self):
        self.ensure_one()
        return {
            "type": "ir.actions.act_window",
            "name": _("Activity of %s", self.user_id.display_name or _("unknown user")),
            "res_model": "auditlog.log",
            "view_mode": "tree,form",
            "domain": [("user_id", "=", self.user_id.id)],
            "context": {"create": False},
        }

    # ------------------------------------------------------------------
    # Correlation engine
    # ------------------------------------------------------------------
    @api.model
    def _cron_correlate(self, sync_first=False):
        cr = self.env.cr
        cr.execute("SELECT pg_try_advisory_xact_lock(%s)", (CORRELATE_LOCK_ID,))
        if not cr.fetchone()[0]:
            _logger.info("SOC correlation already running in another transaction; skipping.")
            return 0
        if sync_first:
            self.env["fail2ban.ban"].sudo()._cron_sync(raise_errors=False)
        Alert = self.sudo()
        created = Alert._rule_suspicious_logins()
        created += Alert._rule_mass_deletion()
        Alert._escalate_followup_activity()
        if created:
            _logger.info("SOC correlation raised %s new alerts.", created)
        return created

    @api.model
    def _cron_purge_expired_logs(self):
        """Purge old high-volume SOC records based on configured retention days (0 = disabled)."""
        now = fields.Datetime.now()
        batch_limit = 1000
        purged = {}

        login_days = self._param_int("login_event_retention_days", 90)
        if login_days > 0:
            cutoff = now - timedelta(days=login_days)
            old_logins = self.env["soc.login.event"].sudo().search(
                [("event_time", "<", cutoff)], limit=batch_limit
            )
            if old_logins:
                purged["soc.login.event"] = len(old_logins)
                old_logins.unlink()

        session_days = self._param_int("work_session_retention_days", 180)
        WorkSession = self.env.get("soc.work.session")
        if WorkSession is not None and session_days > 0:
            cutoff = now - timedelta(days=session_days)
            domain = [("create_date", "<", cutoff)]
            if "state" in WorkSession._fields:
                domain.append(("state", "!=", "open"))
            old_sessions = WorkSession.sudo().search(domain, limit=batch_limit)
            if old_sessions:
                purged["soc.work.session"] = len(old_sessions)
                old_sessions.unlink()

        audit_days = self._param_int("audit_log_retention_days", 365)
        AuditLog = self.env.get("auditlog.log")
        if AuditLog is not None and audit_days > 0:
            cutoff = now - timedelta(days=audit_days)
            old_audits = AuditLog.sudo().search(
                [("create_date", "<", cutoff)], limit=batch_limit
            )
            if old_audits:
                purged["auditlog.log"] = len(old_audits)
                old_audits.unlink()

        if purged:
            _logger.info("SOC retention cleanup purged records: %s", purged)
        return purged

    @api.model
    def _create_once(self, vals):
        if self.search_count([("dedup_key", "=", vals["dedup_key"])], limit=1):
            return False
        return self.create(vals)

    @api.model
    def _rule_suspicious_logins(self):
        icp = self.env["ir.config_parameter"].sudo()
        Login = self.env["soc.login.event"].sudo()
        Ban = self.env["fail2ban.ban"].sudo()
        last_id = int(icp.get_param(PARAM + "last_login_event_id", "0") or 0)
        events = Login.search([("id", ">", last_id)], order="id asc", limit=2000)
        if not events:
            return 0
        ban_days = self._param_int("ban_lookback_days", 7)
        new_ip_days = self._param_int("new_ip_lookback_days", 30)
        created = 0
        for event in events:
            if event.status != "allowed":
                continue
            window = [("banned_at", ">=", event.event_time - timedelta(days=ban_days)),
                      ("banned_at", "<=", event.event_time)]
            if event.ip:
                bans = Ban.search([("ip", "=", event.ip)] + window)
                if bans and self._create_once({
                    "dedup_key": f"banned_ip_login:{event.id}",
                    "rule": "banned_ip_login",
                    "severity": "high",
                    "name": _("%(login)s logged in from banned address %(ip)s", login=event.login, ip=event.ip),
                    "event_time": event.event_time,
                    "user_id": event.user_id.id,
                    "ip": event.ip,
                    "ban_ids": [Command.set(bans.ids)],
                    "login_event_ids": [Command.set(event.ids)],
                    "description": _(
                        "Fail2ban banned %(ip)s %(count)s time(s) in the %(days)s days before this login "
                        "(jails: %(jails)s). A brute-force source that later logs in successfully "
                        "suggests a guessed or leaked password.",
                        ip=event.ip, count=len(bans), days=ban_days,
                        jails=", ".join(sorted(set(bans.mapped("jail")))),
                    ),
                }):
                    created += 1

            if event.login and event.ip and event.user_id:
                candidates = Ban.search([("targeted_logins", "ilike", event.login)] + window)
                targeted = candidates.filtered(lambda b: event.login.lower() in b._targeted_login_set())
                seen_before = Login.search_count([
                    ("user_id", "=", event.user_id.id),
                    ("ip", "=", event.ip),
                    ("status", "=", "allowed"),
                    ("event_time", ">=", event.event_time - timedelta(days=new_ip_days)),
                    ("id", "<", event.id),
                ], limit=1)
                if targeted and not seen_before and self._create_once({
                    "dedup_key": f"targeted_account_new_ip:{event.id}",
                    "rule": "targeted_account_new_ip",
                    "severity": "high",
                    "name": _("Attacked account %(login)s logged in from new address %(ip)s",
                              login=event.login, ip=event.ip),
                    "event_time": event.event_time,
                    "user_id": event.user_id.id,
                    "ip": event.ip,
                    "ban_ids": [Command.set(targeted.ids)],
                    "login_event_ids": [Command.set(event.ids)],
                    "description": _(
                        "Fail2ban blocked password guessing against %(login)s from %(sources)s in the last "
                        "%(days)s days. The account then logged in from %(ip)s, which it had not used in "
                        "%(new_days)s days.",
                        login=event.login, sources=", ".join(sorted(set(targeted.mapped("ip")))),
                        days=ban_days, ip=event.ip, new_days=new_ip_days,
                    ),
                }):
                    created += 1
        icp.set_param(PARAM + "last_login_event_id", str(events[-1].id))
        return created

    @api.model
    def _rule_mass_deletion(self):
        Log = self.env["auditlog.log"].sudo()
        threshold = self._param_int("mass_delete_threshold", 20)
        window = timedelta(minutes=self._param_int("mass_delete_window_minutes", 10))
        since = fields.Datetime.now() - max(timedelta(hours=1), window)
        logs = Log.search(
            [("method", "=", "unlink"), ("create_date", ">=", since),
             ("model_id", "in", self._sensitive_model_ids())],
            order="create_date asc, id asc",
        )
        by_user = defaultdict(list)
        for log in logs:
            by_user[log.user_id].append(log)

        created = 0
        window_minutes = int(window.total_seconds() // 60)
        for user, user_logs in by_user.items():
            start = 0
            end = 0
            while end < len(user_logs):
                while user_logs[end].create_date - user_logs[start].create_date > window:
                    start += 1
                if end - start + 1 < threshold:
                    end += 1
                    continue
                burst_end = end
                while (
                    burst_end + 1 < len(user_logs)
                    and user_logs[burst_end + 1].create_date - user_logs[start].create_date <= window
                ):
                    burst_end += 1
                burst = Log.browse([log.id for log in user_logs[start:burst_end + 1]])
                first = user_logs[start]
                ongoing = self.search([
                    ("rule", "=", "mass_deletion"), ("user_id", "=", user.id), ("state", "!=", "closed"),
                    ("event_time", ">=", first.create_date - window),
                ], limit=1)
                if ongoing:
                    ongoing.audit_log_ids = [Command.link(log_id) for log_id in burst.ids]
                    all_logs = ongoing.audit_log_ids
                    ongoing.write({
                        "name": _("%(user)s deleted %(count)s sensitive records within %(minutes)s minutes",
                                  user=user.display_name or _("Unknown user"), count=len(all_logs),
                                  minutes=window_minutes),
                        "description": _("Models affected: %s", ", ".join(sorted(set(all_logs.mapped("model_id.model"))))),
                    })
                elif self._create_once({
                    "dedup_key": f"mass_deletion:{user.id}:{first.id}",
                    "rule": "mass_deletion",
                    "severity": "high",
                    "name": _("%(user)s deleted %(count)s sensitive records within %(minutes)s minutes",
                              user=user.display_name or _("Unknown user"), count=len(burst),
                              minutes=window_minutes),
                    "event_time": first.create_date,
                    "user_id": user.id,
                    "audit_log_ids": [Command.set(burst.ids)],
                    "description": _("Models affected: %s", ", ".join(sorted(set(burst.mapped("model_id.model"))))),
                }):
                    created += 1
                start = burst_end + 1
                end = start
        return created

    @api.model
    def _escalate_followup_activity(self):
        Log = self.env["auditlog.log"].sudo()
        followup = timedelta(minutes=self._param_int("followup_minutes", 60))
        alerts = self.search([
            ("rule", "in", LOGIN_RULES),
            ("state", "!=", "closed"),
            ("user_id", "!=", False),
            ("event_time", ">=", fields.Datetime.now() - followup - timedelta(minutes=30)),
        ])
        for alert in alerts:
            logs = Log.search([
                ("user_id", "=", alert.user_id.id),
                ("create_date", ">=", alert.event_time),
                ("create_date", "<=", alert.event_time + followup),
            ] + self._sensitive_change_domain())
            new_logs = logs - alert.audit_log_ids
            if not new_logs:
                continue
            vals = {"audit_log_ids": [Command.link(log_id) for log_id in new_logs.ids]}
            if alert.severity != "critical":
                vals["severity"] = "critical"
                vals["description"] = (alert.description or "") + "\n\n" + _(
                    "Escalated: the user changed sensitive records within %s minutes of this login.",
                    int(followup.total_seconds() // 60),
                )
            alert.write(vals)
