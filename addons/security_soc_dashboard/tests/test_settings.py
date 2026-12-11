from odoo.exceptions import ValidationError
from odoo.tests.common import TransactionCase, tagged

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

    def test_blank_jail_rejected(self):
        with self.assertRaises(ValidationError):
            self._settings(soc_block_jail="  ")

    def test_blank_sensitive_models_rejected(self):
        with self.assertRaises(ValidationError):
            self._settings(soc_sensitive_models="")
