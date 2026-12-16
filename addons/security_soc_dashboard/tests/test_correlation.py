from datetime import timedelta, timezone

from odoo import fields
from odoo.exceptions import AccessError, UserError
from odoo.tests.common import TransactionCase, new_test_user, tagged


@tagged("post_install", "-at_install")
class TestCorrelation(TransactionCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.user = cls.env["res.users"].create({"name": "Victim", "login": "victim@example.com"})
        cls.Ban = cls.env["fail2ban.ban"].sudo()
        cls.Login = cls.env["soc.login.event"].sudo()
        cls.Alert = cls.env["soc.alert"].sudo()
        cls.env["ir.config_parameter"].sudo().set_param("security_soc_dashboard.last_login_event_id", "0")

    def _ban(self, ip, minutes_ago, lines=""):
        when = fields.Datetime.now() - timedelta(minutes=minutes_ago)
        return self.Ban.create({
            "ip": ip, "jail": "odoo-login", "banned_ts": int(when.replace(tzinfo=timezone.utc).timestamp()),
            "banned_at": when, "matched_lines": lines,
        })

    def test_targeted_logins_extraction_ignores_injected_from(self):
        ban = self._ban("203.0.113.1", 5, (
            "2026-10-15 10:00:00,1 42 INFO db odoo.addons.base.models.res_users: "
            "Login failed for db:db login:admin from 8.8.8.8 from 203.0.113.1"
        ))
        self.assertEqual(ban.targeted_logins, "admin from 8.8.8.8")

    def test_login_from_banned_ip_raises_high_alert(self):
        self._ban("203.0.113.7", 30)
        self.Login.create({"user_id": self.user.id, "login": self.user.login, "ip": "203.0.113.7"})
        self.Alert._cron_correlate()
        alert = self.Alert.search([("rule", "=", "banned_ip_login"), ("ip", "=", "203.0.113.7")])
        self.assertEqual(len(alert), 1)
        self.assertEqual(alert.severity, "high")
        self.Alert._cron_correlate()
        self.assertEqual(self.Alert.search_count([("rule", "=", "banned_ip_login"), ("ip", "=", "203.0.113.7")]), 1,
                         "no duplicates")

    def test_attacked_account_new_ip(self):
        self._ban("198.51.100.9", 60, (
            "x 1 INFO db odoo.addons.base.models.res_users: "
            "Login failed for db:db login:Victim@example.com from 198.51.100.9"
        ))
        self.Login.create({"user_id": self.user.id, "login": self.user.login, "ip": "192.0.2.44"})
        self.Alert._cron_correlate()
        self.assertTrue(self.Alert.search([("rule", "=", "targeted_account_new_ip"), ("user_id", "=", self.user.id)]))

    def test_analyst_can_open_dashboard(self):
        analyst = new_test_user(self.env, login="dash_analyst",
                                groups="base.group_user,security_soc_dashboard.group_soc_analyst")
        dashboard = self.env["soc.dashboard"].with_user(analyst).create({})
        self.assertGreaterEqual(dashboard.kpi_sensitive_changes, 0)
        self.assertGreaterEqual(dashboard.kpi_deletions, 0)
        with self.assertRaises(AccessError):
            dashboard.action_sync_and_correlate()

    def test_blocked_logins_do_not_trigger_alerts_or_suppress_new_ip(self):
        self._ban("203.0.113.88", 20, (
            "x 1 INFO db odoo.addons.base.models.res_users: "
            "Login failed for db:db login:victim@example.com from 203.0.113.88"
        ))
        # Failed password from a banned IP must NOT trigger banned_ip_login.
        self.Login.create({
            "user_id": self.user.id, "login": self.user.login, "ip": "203.0.113.88",
            "status": "blocked", "reason": "invalid_credentials",
        })
        # Failed attempt from a brand-new IP must NOT trigger or mark IP as seen before.
        self.Login.create({
            "user_id": self.user.id, "login": self.user.login, "ip": "198.51.100.77",
            "status": "blocked", "reason": "invalid_credentials",
        })
        self.Alert._cron_correlate()
        self.assertFalse(self.Alert.search([("ip", "in", ("203.0.113.88", "198.51.100.77"))]))

        # Subsequent successful login from 198.51.100.77 MUST still raise targeted_account_new_ip.
        self.Login.create({
            "user_id": self.user.id, "login": self.user.login, "ip": "198.51.100.77",
            "status": "allowed", "reason": "authenticated",
        })
        self.Alert._cron_correlate()
        self.assertTrue(self.Alert.search([
            ("rule", "=", "targeted_account_new_ip"),
            ("ip", "=", "198.51.100.77"),
        ]))

    def test_mass_deletion_captures_full_burst_and_block_ip_requires_ip(self):
        partner_model = self.env["ir.model"]._get("res.partner")
        Log = self.env["auditlog.log"].sudo()
        for i in range(25):
            Log.create({
                "name": f"Del {i}", "model_id": partner_model.id,
                "res_id": 5000 + i, "user_id": self.user.id, "method": "unlink",
            })
        self.Alert._cron_correlate()
        alert = self.Alert.search([("rule", "=", "mass_deletion"), ("user_id", "=", self.user.id)], limit=1)
        self.assertTrue(alert)
        self.assertEqual(len(alert.audit_log_ids), 25)
        self.env.user.groups_id |= self.env.ref("fail2ban_logger.group_fail2ban_manager")
        with self.assertRaises(UserError):
            alert.action_block_ip()

    def test_followup_activity_escalates_login_alert_to_critical(self):
        # auditlog create_date is the transaction start, so put the login (and the ban before it) earlier.
        self._ban("203.0.113.99", 30)
        self.Login.create({
            "user_id": self.user.id, "login": self.user.login, "ip": "203.0.113.99",
            "event_time": fields.Datetime.now() - timedelta(minutes=10),
        })
        self.Alert._cron_correlate()
        alert = self.Alert.search([("rule", "=", "banned_ip_login"), ("ip", "=", "203.0.113.99")], limit=1)
        self.assertEqual(alert.severity, "high")

        users_model = self.env["ir.model"]._get("res.users")
        self.env["auditlog.log"].sudo().create({
            "name": "Modified", "model_id": users_model.id,
            "res_id": self.user.id, "user_id": self.user.id, "method": "write",
        })
        self.Alert._cron_correlate()
        alert.invalidate_recordset()
        self.assertEqual(alert.severity, "critical")
        self.assertTrue(alert.audit_log_ids)
