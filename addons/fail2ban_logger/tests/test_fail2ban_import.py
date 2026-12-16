import json
import logging
import os
import sqlite3
import tempfile
import time
from unittest.mock import patch

from odoo.exceptions import AccessError, UserError, ValidationError
from odoo.tests.common import TransactionCase, new_test_user, tagged
from odoo.tools import config

from ..log_hardening import EscapeControlCharacters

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

    def test_repeat_ban_keeps_only_latest_active(self):
        now = int(time.time())
        self._add_ban("sshd", "203.0.113.50", now - 300, bantime=600, active=True)
        Ban = self.env["fail2ban.ban"]
        Ban._cron_sync(raise_errors=True)
        old_ban = Ban.search([("ip", "=", "203.0.113.50")])
        self.assertTrue(old_ban.is_active)

        # Second ban for the same (jail, ip) arrives while the first was still marked active.
        self._add_ban("sshd", "203.0.113.50", now - 5, bantime=1200, active=True)
        Ban._cron_sync(raise_errors=True)
        old_ban.invalidate_recordset()
        bans = Ban.search([("ip", "=", "203.0.113.50")], order="banned_ts asc")
        self.assertEqual(len(bans), 2)
        self.assertFalse(bans[0].is_active, "older ban record must be deactivated")
        self.assertTrue(bans[1].is_active, "latest ban record must stay active")

    def test_bridge_and_sync_access_control(self):
        plain_user = new_test_user(self.env, login="f2b_plain", groups="base.group_user")
        viewer = new_test_user(
            self.env, login="f2b_viewer",
            groups="base.group_user,fail2ban_logger.group_fail2ban_viewer",
        )
        bridge_plain = self.env["fail2ban.bridge"].with_user(plain_user)
        with self.assertRaises(AccessError):
            bridge_plain.run_helper("status")
        with self.assertRaises(AccessError):
            bridge_plain.fetch_bans()
        with self.assertRaises(AccessError):
            bridge_plain.fetch_active_bans()
        with self.assertRaises(AccessError):
            self.env["fail2ban.ban"].with_user(plain_user).action_sync_now()

        bridge_viewer = self.env["fail2ban.bridge"].with_user(viewer)
        with self.assertRaises(AccessError):
            bridge_viewer.run_helper("status")
        self.assertEqual(bridge_viewer.fetch_bans(), [])

        with self.assertRaises(UserError):
            self.env["fail2ban.bridge"].check_jail("-leading-dash")

    def test_wizard_persists_applied_config_and_deduplicates_loopback(self):
        self.env.user.groups_id |= self.env.ref("fail2ban_logger.group_fail2ban_manager")
        wizard = self.env["fail2ban.config.wizard"].create({
            "protect_ssh": False,
            "max_retry": 3,
            "ban_time_minutes": 120,
            "ignore_ips": "127.0.0.1/8, ::1, 10.10.0.0/16, 10.10.0.0/16",
        })
        self.assertEqual(wizard._ignore_networks(), ["10.10.0.0/16"])
        with patch.object(type(self.env["fail2ban.bridge"]), "run_helper", return_value="ok"):
            wizard.action_apply()
        reopened = self.env["fail2ban.config.wizard"].create({})
        self.assertFalse(reopened.protect_ssh)
        self.assertEqual(reopened.max_retry, 3)
        self.assertEqual(reopened.ban_time_minutes, 120)
        self.assertEqual(reopened.ignore_ips, "127.0.0.1/8, ::1, 10.10.0.0/16, 10.10.0.0/16")

    def test_log_hardening_escapes_tuple_and_dict_args(self):
        flt = EscapeControlCharacters()
        rec_tuple = logging.LogRecord("test", logging.INFO, "", 0, "login:%s", ("a\nb",), None)
        flt.filter(rec_tuple)
        self.assertEqual(rec_tuple.args, ("a\\x0ab",))

        rec_dict = logging.LogRecord("test", logging.INFO, "", 0, "login:%(u)s", ({"u": "x\ry"},), None)
        flt.filter(rec_dict)
        self.assertEqual(rec_dict.args, {"u": "x\\x0dy"})
