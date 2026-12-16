import ipaddress
import uuid
from collections import Counter
from datetime import timedelta

from markupsafe import Markup
from psycopg2 import IntegrityError

from odoo import _, api, fields, models
from odoo.exceptions import AccessError

PERIODS = [("1", "Last 24 hours"), ("7", "Last 7 days"), ("30", "Last 30 days")]
LIST_LIMIT = 80


class SocDashboard(models.Model):
    """One record per analyst, so each person keeps their own period filter.

    Everything except `period` is computed on read: the dashboard stores no
    security data of its own, it only arranges the other models side by side.
    """

    _name = "soc.dashboard"
    _description = "Security operations dashboard"

    user_id = fields.Many2one("res.users", required=True, default=lambda self: self.env.user,
                              ondelete="cascade", index=True)
    period = fields.Selection(PERIODS, string="Show", required=True, default="1")

    kpi_open_alerts = fields.Integer(compute="_compute_dashboard")
    kpi_active_bans = fields.Integer(compute="_compute_dashboard")
    kpi_bans = fields.Integer(compute="_compute_dashboard")
    kpi_attacker_ips = fields.Integer(compute="_compute_dashboard")
    kpi_sensitive_changes = fields.Integer(compute="_compute_dashboard")
    kpi_deletions = fields.Integer(compute="_compute_dashboard")
    kpi_logins = fields.Integer(compute="_compute_dashboard")
    kpi_blocked_logins = fields.Integer(compute="_compute_dashboard")

    ban_ids = fields.Many2many("fail2ban.ban", compute="_compute_dashboard")
    audit_log_ids = fields.Many2many("auditlog.log", compute="_compute_dashboard")
    alert_ids = fields.Many2many("soc.alert", compute="_compute_dashboard")
    login_event_ids = fields.Many2many("soc.login.event", compute="_compute_dashboard")
    top_attackers_html = fields.Html(compute="_compute_dashboard", sanitize=False)

    _sql_constraints = [("user_unique", "unique(user_id)", "Each user has one dashboard.")]

    def _compute_display_name(self):
        for dashboard in self:
            dashboard.display_name = _("Security Operations")

    def _period_start(self):
        self.ensure_one()
        return fields.Datetime.now() - timedelta(days=int(self.period or "1"))

    @api.depends("period")
    def _compute_dashboard(self):
        Ban = self.env["fail2ban.ban"]
        Log = self.env["auditlog.log"]
        Alert = self.env["soc.alert"]
        Login = self.env["soc.login.event"]
        sensitive = Alert._sensitive_change_domain()
        for dash in self:
            start = dash._period_start()
            ban_domain = [("banned_at", ">=", start)]
            log_domain = [("create_date", ">=", start)] + sensitive
            open_alerts = [("state", "!=", "closed")]
            login_domain = [("event_time", ">=", start)]

            dash.kpi_open_alerts = Alert.search_count(open_alerts)
            dash.kpi_active_bans = Ban.search_count([("is_active", "=", True)])
            dash.kpi_bans = Ban.search_count(ban_domain)
            per_ip = Ban._read_group(ban_domain, ["ip"], ["__count"], order="__count desc")
            dash.kpi_attacker_ips = len(per_ip)
            dash.kpi_sensitive_changes = Log.search_count(log_domain)
            dash.kpi_deletions = Log.search_count(log_domain + [("method", "=", "unlink")])
            dash.kpi_logins = Login.search_count(login_domain)
            dash.kpi_blocked_logins = Login.search_count(login_domain + [("status", "=", "blocked")])

            dash.ban_ids = Ban.search(ban_domain, limit=LIST_LIMIT)
            dash.audit_log_ids = Log.search(log_domain, order="create_date desc, id desc", limit=LIST_LIMIT)
            dash.alert_ids = Alert.search(open_alerts, limit=LIST_LIMIT)
            dash.login_event_ids = Login.search(login_domain, limit=LIST_LIMIT)

            logins = Counter()
            for ban in Ban.search(ban_domain + [("targeted_logins", "!=", False)], limit=1000):
                for login in (ban.targeted_logins or "").splitlines():
                    cleaned = login.strip().lower()
                    if cleaned:
                        logins[cleaned] += 1
            dash.top_attackers_html = self._render_top_tables(per_ip[:10], logins.most_common(10))

    @api.model
    def _render_top_tables(self, ip_rows, login_rows):
        # Logins come straight from attacker input: escape everything.
        def table(title, header, rows):
            if not rows:
                body = Markup('<tr><td colspan="2" class="text-muted">%s</td></tr>') % _("Nothing in this period")
            else:
                body = Markup("").join(
                    Markup('<tr><td class="text-break">%s</td><td class="text-end">%s</td></tr>') % (key, count)
                    for key, count in rows
                )
            return Markup(
                '<h5 class="mt-2">%s</h5><table class="table table-sm mb-3">'
                '<thead><tr><th>%s</th><th class="text-end">%s</th></tr></thead><tbody>%s</tbody></table>'
            ) % (title, header, _("Bans"), body)

        return table(_("Most banned addresses"), _("Address"), ip_rows) + table(
            _("Most attacked accounts"), _("Login"), login_rows
        )

    # ------------------------------------------------------------------
    # Opening and buttons
    # ------------------------------------------------------------------
    @api.model
    def action_open_dashboard(self):
        dashboard = self.search([("user_id", "=", self.env.uid)], limit=1)
        if not dashboard:
            try:
                with self.env.cr.savepoint():
                    dashboard = self.create({})
            except IntegrityError:
                dashboard = self.search([("user_id", "=", self.env.uid)], limit=1)
        return {
            "type": "ir.actions.act_window",
            "name": _("Security Operations"),
            "res_model": self._name,
            "res_id": dashboard.id,
            "view_mode": "form",
            "views": [(False, "form")],
            "target": "current",
        }

    @api.model
    def _ask_agent_action(self, question):
        """Open the dashboard with `question` typed into the agent panel (not sent).
        Callers build the question from record ids and validated IPs only, never from
        attacker-controlled text: the panel sends it as the analyst's own words."""
        self.env["soc.agent.conversation"]._check_soc_user()
        action = self.action_open_dashboard()
        action["context"] = {"soc_agent_prefill": question, "soc_agent_prefill_key": uuid.uuid4().hex}
        return action

    @api.model
    def _safe_ip(self, value):
        try:
            return str(ipaddress.ip_address((value or "").strip()))
        except ValueError:
            return ""

    def action_refresh(self):
        return True  # the button saves and re-reads the record, recomputing everything

    def action_sync_and_correlate(self):
        if not self.env.su and not self.env.user.has_group("security_soc_dashboard.group_soc_manager"):
            raise AccessError(_("Only SOC managers can run manual sync and correlation."))
        self.env["fail2ban.ban"]._cron_sync(raise_errors=True)
        self.env["soc.alert"]._cron_correlate(sync_first=False)
        return True

    def _list_action(self, name, model, domain, context=None):
        return {
            "type": "ir.actions.act_window",
            "name": name,
            "res_model": model,
            "view_mode": "tree,form",
            "domain": domain,
            "context": dict(context or {}, create=False),
        }

    def action_open_alerts(self):
        return self._list_action(_("Open alerts"), "soc.alert", [("state", "!=", "closed")])

    def action_open_active_bans(self):
        return self._list_action(_("Active bans"), "fail2ban.ban", [("is_active", "=", True)])

    def action_open_bans(self):
        return self._list_action(_("Bans"), "fail2ban.ban", [("banned_at", ">=", self._period_start())])

    def action_open_attacker_ips(self):
        return self._list_action(
            _("Attacker IPs"),
            "fail2ban.ban",
            [("banned_at", ">=", self._period_start())],
            context={"group_by": "ip"},
        )

    def action_open_sensitive_changes(self):
        domain = [("create_date", ">=", self._period_start())] + self.env["soc.alert"]._sensitive_change_domain()
        return self._list_action(_("Sensitive changes"), "auditlog.log", domain)

    def action_open_deletions(self):
        domain = [("create_date", ">=", self._period_start()), ("method", "=", "unlink")] + \
            self.env["soc.alert"]._sensitive_change_domain()
        return self._list_action(_("Deletions"), "auditlog.log", domain)

    def _login_event_list_action(self, name, domain):
        tree_view = self.env.ref("security_soc_dashboard.view_soc_login_event_investigate_tree", raise_if_not_found=False)
        form_view = self.env.ref("security_soc_dashboard.view_soc_login_event_form", raise_if_not_found=False)
        search_view = self.env.ref("security_soc_dashboard.view_soc_login_event_search", raise_if_not_found=False)
        return {
            "type": "ir.actions.act_window",
            "name": name,
            "res_model": "soc.login.event",
            "view_mode": "tree,form",
            "views": [
                (tree_view.id if tree_view else False, "tree"),
                (form_view.id if form_view else False, "form"),
            ],
            "search_view_id": search_view.id if search_view else False,
            "domain": domain,
            "context": {"create": False},
        }

    def action_open_logins(self):
        return self._login_event_list_action(_("Logins"), [("event_time", ">=", self._period_start())])

    def action_open_blocked_logins(self):
        domain = [("event_time", ">=", self._period_start()), ("status", "=", "blocked")]
        return self._login_event_list_action(_("Blocked logins"), domain)