from datetime import timedelta

from odoo import fields
from odoo.exceptions import AccessError, UserError, ValidationError
from odoo.tests.common import TransactionCase, new_test_user, tagged


@tagged("post_install", "-at_install")
class TestNetworkAccessAndLoginEvents(TransactionCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.employee = new_test_user(cls.env, login="soc_emp", groups="base.group_user")
        cls.portal_user = new_test_user(cls.env, login="soc_portal", groups="base.group_portal")
        cls.analyst = new_test_user(
            cls.env, login="soc_analyst_na",
            groups="base.group_user,security_soc_dashboard.group_soc_analyst",
        )
        cls.soc_manager = new_test_user(
            cls.env, login="soc_mgr_na",
            groups="base.group_user,security_soc_dashboard.group_soc_manager",
        )
        cls.ICP = cls.env["ir.config_parameter"].sudo()
        cls.ICP.set_param("security_soc_dashboard.enforce_company_network", "True")
        cls.ICP.set_param("security_soc_dashboard.company_networks", "127.0.0.1,172.16.0.0/12")
        cls.ICP.set_param("security_soc_dashboard.notification_cooldown_minutes", "60")

    def test_company_network_portal_exemption_and_ipv4_mapped_ipv6(self):
        Users = self.env["res.users"]
        # Internal employee inside company network (including IPv4-mapped IPv6)
        self.assertTrue(Users._soc_check_network_access(self.employee.id, "172.16.0.10", env=self.env))
        self.assertTrue(Users._soc_check_network_access(self.employee.id, "::ffff:172.16.0.10", env=self.env))
        # Internal employee outside company network without pass
        self.assertFalse(Users._soc_check_network_access(self.employee.id, "203.0.113.5", env=self.env))
        # Portal user is exempt even outside company network
        self.assertTrue(Users._soc_check_network_access(self.portal_user.id, "203.0.113.5", env=self.env))

    def test_temporary_remote_access_validation_status_and_search(self):
        Users = self.env["res.users"]
        # Enabling remote access without an IP must fail
        with self.assertRaises(ValidationError):
            self.employee.sudo().write({"soc_temp_remote_access": True, "soc_allowed_remote_ip": False})

        # Active pass
        future = fields.Datetime.now() + timedelta(hours=2)
        self.employee.sudo().write({
            "soc_temp_remote_access": True,
            "soc_allowed_remote_ip": "203.0.113.20",
            "soc_remote_access_until": future,
        })
        self.assertEqual(self.employee.sudo().soc_remote_access_status, "active")
        self.assertTrue(Users._soc_check_network_access(self.employee.id, "203.0.113.20", env=self.env))
        self.assertFalse(Users._soc_check_network_access(self.employee.id, "203.0.113.21", env=self.env))
        self.assertIn(self.employee, Users.sudo().search([("soc_remote_access_status", "=", "active")]))
        self.assertNotIn(self.employee, Users.sudo().search([("soc_remote_access_status", "=", "expired")]))

        # Expired pass
        past = fields.Datetime.now() - timedelta(minutes=5)
        self.employee.sudo().write({"soc_remote_access_until": past})
        self.employee.invalidate_recordset()
        self.assertEqual(self.employee.sudo().soc_remote_access_status, "expired")
        self.assertFalse(Users._soc_check_network_access(self.employee.id, "203.0.113.20", env=self.env))
        self.assertIn(self.employee, Users.sudo().search([("soc_remote_access_status", "=", "expired")]))
        self.assertNotIn(self.employee, Users.sudo().search([("soc_remote_access_status", "=", "active")]))

    def test_soc_manager_cannot_modify_non_remote_fields_on_other_users(self):
        # Allowed: edit remote access fields on another user
        self.employee.with_user(self.soc_manager).write({
            "soc_temp_remote_access": True,
            "soc_allowed_remote_ip": "198.51.100.10",
        })
        self.assertEqual(self.employee.sudo().soc_allowed_remote_ip, "198.51.100.10")

        # Forbidden: archive/rename another user without base.group_erp_manager
        with self.assertRaises(AccessError):
            self.employee.with_user(self.soc_manager).write({"active": False})
        with self.assertRaises(AccessError):
            self.employee.with_user(self.soc_manager).write({"name": "Hacked"})

        # Allowed: edit own preferences
        self.soc_manager.with_user(self.soc_manager).write({"tz": "UTC"})

        # Regular employee cannot edit remote access fields
        with self.assertRaises(AccessError):
            self.employee.with_user(self.employee).write({"soc_allowed_remote_ip": "198.51.100.11"})

    def test_open_remote_access_does_not_overwrite_allowed_ip(self):
        self.employee.sudo().write({
            "soc_temp_remote_access": True,
            "soc_allowed_remote_ip": "203.0.113.10",
            "soc_remote_access_until": fields.Datetime.now() + timedelta(hours=4),
        })
        attacker_event = self.env["soc.login.event"].sudo().create({
            "user_id": self.employee.id,
            "login": self.employee.login,
            "ip": "45.155.205.233",
            "status": "blocked",
            "reason": "outside_network",
        })
        action = attacker_event.with_user(self.soc_manager).action_open_remote_access()
        self.assertEqual(action["res_model"], "res.users")
        self.employee.invalidate_recordset()
        self.assertEqual(
            self.employee.sudo().soc_allowed_remote_ip,
            "203.0.113.10",
            "Opening remote access view must never silently overwrite an existing allowed IP",
        )

        # Portal user login event should raise friendly UserError
        portal_event = self.env["soc.login.event"].sudo().create({
            "user_id": self.portal_user.id,
            "login": self.portal_user.login,
            "ip": "203.0.113.99",
            "status": "allowed",
            "reason": "authenticated",
        })
        with self.assertRaises(UserError):
            portal_event.with_user(self.soc_manager).action_open_remote_access()

    def test_correlation_context_24h_window_is_upper_bounded(self):
        Login = self.env["soc.login.event"].sudo()
        old_time = fields.Datetime.now() - timedelta(days=10)
        old_event = Login.create({
            "user_id": self.employee.id,
            "login": self.employee.login,
            "ip": "192.0.2.55",
            "status": "allowed",
            "reason": "authenticated",
            "event_time": old_time,
        })
        # Newer event 5 days later must NOT be counted in the old event's 24h window.
        Login.create({
            "user_id": self.employee.id,
            "login": self.employee.login,
            "ip": "192.0.2.55",
            "status": "blocked",
            "reason": "invalid_credentials",
            "event_time": old_time + timedelta(days=5),
        })
        old_event.invalidate_recordset()
        self.assertEqual(old_event.recent_ip_attempts_24h, 1)
        self.assertEqual(old_event.recent_ip_blocked_24h, 0)

    def test_outside_network_notification_cooldown(self):
        Login = self.env["soc.login.event"].sudo()
        ev1 = Login.create({
            "user_id": self.employee.id,
            "login": self.employee.login,
            "ip": "198.51.100.200",
            "status": "blocked",
            "reason": "outside_network",
        })
        ev2 = Login.create({
            "user_id": self.employee.id,
            "login": self.employee.login,
            "ip": "198.51.100.200",
            "status": "blocked",
            "reason": "outside_network",
        })
        self.assertTrue(ev1.notified)
        self.assertFalse(ev2.notified, "Second attempt within cooldown must not re-notify")
