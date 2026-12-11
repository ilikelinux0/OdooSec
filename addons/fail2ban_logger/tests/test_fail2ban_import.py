import json
import os
import sqlite3
import tempfile
import time
from unittest.mock import patch

from odoo.exceptions import ValidationError
from odoo.tests.common import TransactionCase, tagged
from odoo.tools import config

SCHEMA = """
CREATE TABLE jails(name TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1);
CREATE TABLE bans(jail TEXT NOT NULL, ip TEXT, timeofban INTEGER NOT NULL,
                  bantime INTEGER NOT NULL, bancount INTEGER NOT NULL DEFAULT 1, data JSON);
CREATE TABLE bips(ip TEXT NOT NULL, jail TEXT NOT NULL, timeofban INTEGER NOT NULL,
                  bantime INTEGER NOT NULL, bancount INTEGER NOT NULL DEFAULT 1, data JSON,
                  PRIMARY KEY(ip, jail));
"""


@tagged("post_install", "-at_install")
class TestFail2banImport(TransactionCase):
    def setUp(self):
        super().setUp()
        handle, self.db_path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(handle)
        self.addCleanup(os.unlink, self.db_path)
        with sqlite3.connect(self.db_path) as conn:
            conn.executescript(SCHEMA)
        patcher = patch.dict(config.options, {"fail2ban_db_path": self.db_path})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.env["ir.config_parameter"].sudo().set_param("fail2ban_logger.last_ban_ts", "0")

    def _add_ban(self, jail, ip, ts, bantime=600, active=True, matches=()):
        data = json.dumps({"matches": list(matches), "failures": len(matches)})
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("INSERT INTO bans VALUES (?,?,?,?,1,?)", (jail, ip, ts, bantime, data))
            if active:
                conn.execute("INSERT OR REPLACE INTO bips VALUES (?,?,?,?,1,?)", (ip, jail, ts, bantime, data))

    def test_import_is_idempotent_and_tracks_active_state(self):
        now = int(time.time())
        self._add_ban("sshd", "203.0.113.5", now - 30, matches=["line one", ["frag", "ment"]])
        self._add_ban("odoo-login", "198.51.100.7", now - 7200, bantime=600, active=False)
        Ban = self.env["fail2ban.ban"]

        self.assertEqual(Ban._cron_sync(raise_errors=True), 2)
        self.assertEqual(Ban._cron_sync(raise_errors=True), 0, "second run must not duplicate")

        ssh = Ban.search([("ip", "=", "203.0.113.5")])
        self.assertTrue(ssh.is_active)
        self.assertEqual(ssh.failure_count, 2)
        self.assertEqual(ssh.matched_lines, "line one\nfragment")
        self.assertFalse(Ban.search([("ip", "=", "198.51.100.7")]).is_active)

        with sqlite3.connect(self.db_path) as conn:  # Fail2ban lifts the ban
            conn.execute("DELETE FROM bips")
        Ban._cron_sync(raise_errors=True)
        self.assertFalse(ssh.is_active)

    def test_unban_calls_helper_with_validated_arguments(self):
        self._add_ban("sshd", "203.0.113.9", int(time.time()))
        Ban = self.env["fail2ban.ban"]
        Ban._cron_sync(raise_errors=True)
        ban = Ban.search([("ip", "=", "203.0.113.9")])
        # action_unban is restricted to Fail2ban managers; the test runs as the system user.
        self.env.user.groups_id |= self.env.ref("fail2ban_logger.group_fail2ban_manager")
        with patch.object(type(self.env["fail2ban.bridge"]), "run_helper", return_value="1") as helper:
            ban.action_unban()
        helper.assert_called_once_with("unban", "sshd", "203.0.113.9")
        self.assertFalse(ban.is_active)
        self.assertEqual(ban.unbanned_by_id, self.env.user)

    def test_wizard_rejects_bad_networks(self):
        wizard = self.env["fail2ban.config.wizard"].create({})
        with self.assertRaises(ValidationError):
            wizard.write({"ignore_ips": "10.0.0.0/8; rm -rf /"})
