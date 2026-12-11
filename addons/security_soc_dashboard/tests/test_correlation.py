from datetime import timedelta

from odoo import fields
from odoo.tests.common import TransactionCase, tagged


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
            "ip": ip, "jail": "odoo-login", "banned_ts": int(when.timestamp()),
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
        from odoo.tests.common import new_test_user
        analyst = new_test_user(self.env, login="dash_analyst",
                                groups="base.group_user,security_soc_dashboard.group_soc_analyst")
        dashboard = self.env["soc.dashboard"].with_user(analyst).create({})
        self.assertGreaterEqual(dashboard.kpi_sensitive_changes, 0)
        self.assertGreaterEqual(dashboard.kpi_deletions, 0)
