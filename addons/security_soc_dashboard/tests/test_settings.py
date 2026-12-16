from odoo.exceptions import ValidationError
from odoo.tests.common import TransactionCase, new_test_user, tagged

PARAM = "security_soc_dashboard."


@tagged("post_install", "-at_install")
class TestSocSettings(TransactionCase):
    def _settings(self, **vals):
        return self.env["res.config.settings"].create(vals)

    def test_zero_cooldown_and_false_flag_persist(self):
        self._settings(soc_notification_cooldown_minutes=0, soc_enforce_company_network=False).execute()
        ICP = self.env["ir.config_parameter"].sudo()
        self.assertEqual(ICP.get_param(PARAM + "notification_cooldown_minutes"), "0")
        self.assertEqual(ICP.get_param(PARAM + "enforce_company_network"), "False")
        fresh = self.env["res.config.settings"].create({})
        self.assertEqual(fresh.soc_notification_cooldown_minutes, 0)
        self.assertFalse(fresh.soc_enforce_company_network)

    def test_agent_settings_persist(self):
        self._settings(soc_agent_enabled=True, soc_agent_api_key="k", soc_agent_model="m").execute()
        ICP = self.env["ir.config_parameter"].sudo()
        self.assertEqual(ICP.get_param(PARAM + "agent_enabled"), "True")
        self.assertEqual(ICP.get_param(PARAM + "agent_api_key"), "k")
        self.assertEqual(ICP.get_param(PARAM + "agent_model"), "m")
        fresh = self.env["res.config.settings"].create({})
        self.assertTrue(fresh.soc_agent_enabled)
        self.assertEqual(fresh.soc_agent_model, "m")
        with self.assertRaises(ValidationError):
            self._settings(soc_agent_model="  ")

    def test_blank_jail_rejected(self):
        with self.assertRaises(ValidationError):
            self._settings(soc_block_jail="  ")

    def test_blank_sensitive_models_rejected(self):
        with self.assertRaises(ValidationError):
            self._settings(soc_sensitive_models="")

    def test_invalid_jail_name_rejected(self):
        with self.assertRaises(ValidationError):
            self._settings(soc_block_jail="bad jail; rm")
        with self.assertRaises(ValidationError):
            self._settings(soc_block_jail="-invalid")

    def test_create_without_execute_does_not_persist_settings(self):
        ICP = self.env["ir.config_parameter"].sudo()
        ICP.set_param(PARAM + "notification_cooldown_minutes", "45")
        self._settings(soc_notification_cooldown_minutes=15)
        self.assertEqual(
            ICP.get_param(PARAM + "notification_cooldown_minutes"),
            "45",
            "Discarded settings record must not overwrite ir.config_parameter",
        )

    def test_system_admin_in_soc_manager_can_read_other_config_params(self):
        admin_user = new_test_user(
            self.env,
            login="sys_and_soc_admin",
            groups="base.group_system,security_soc_dashboard.group_soc_manager",
        )
        self.env["ir.config_parameter"].sudo().set_param("test.non_soc_param", "hello")
        found = self.env["ir.config_parameter"].with_user(admin_user).search([
            ("key", "=", "test.non_soc_param"),
        ])
        self.assertEqual(found.value, "hello")
