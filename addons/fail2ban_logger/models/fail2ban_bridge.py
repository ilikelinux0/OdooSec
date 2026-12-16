"""The only place in Odoo that touches Fail2ban.

Reading: SQLite, read-only (lib/f2b_sqlite.py).
Writing: `sudo -n /usr/local/bin/odoo-f2b-helper <command> <args>`, never a
shell, never a file handed to root.
"""
import ipaddress
import logging
import re
import subprocess

from odoo import _, api, models
from odoo.exceptions import AccessError, UserError
from odoo.tools import config

from ..lib import f2b_sqlite

_logger = logging.getLogger(__name__)

DEFAULT_DB_PATH = "/var/lib/fail2ban/fail2ban.sqlite3"
DEFAULT_HELPER_PATH = "/usr/local/bin/odoo-f2b-helper"
SUDO = "/usr/bin/sudo"
JAIL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
HELPER_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}
VIEWER_GROUP = "fail2ban_logger.group_fail2ban_viewer"
MANAGER_GROUP = "fail2ban_logger.group_fail2ban_manager"


class Fail2banBridge(models.AbstractModel):
    _name = "fail2ban.bridge"
    _description = "Fail2ban bridge (database reader and privileged helper)"

    # Paths come from odoo.conf, not from database settings: changing them must
    # require access to the server, not just the Odoo admin account.
    @api.model
    def _db_path(self):
        return config.get("fail2ban_db_path") or DEFAULT_DB_PATH

    @api.model
    def _helper_path(self):
        return config.get("fail2ban_helper_path") or DEFAULT_HELPER_PATH

    # ---- access checks ---------------------------------------------------
    @api.model
    def _check_viewer(self):
        if not self.env.su and not self.env.user.has_group(VIEWER_GROUP):
            raise AccessError(_("Only Fail2ban viewers can read Fail2ban data."))

    @api.model
    def _check_manager(self):
        if not self.env.su and not self.env.user.has_group(MANAGER_GROUP):
            raise AccessError(_("Only Fail2ban managers can run Fail2ban actions."))

    # ---- reading ---------------------------------------------------------
    @api.model
    def fetch_bans(self, since_ts=0, limit=5000):
        self._check_viewer()
        return f2b_sqlite.run_query(self._db_path(), f2b_sqlite.read_bans, since_ts, limit)

    @api.model
    def fetch_active_bans(self, now_ts=None):
        self._check_viewer()
        return f2b_sqlite.run_query(self._db_path(), f2b_sqlite.read_active, now_ts)

    # ---- validation (the helper validates again; this is defence in depth)
    @api.model
    def normalize_ip(self, value):
        try:
            return str(ipaddress.ip_address((value or "").strip()))
        except ValueError:
            raise UserError(_("%s is not a valid IP address.", value)) from None

    @api.model
    def check_jail(self, name):
        if not JAIL_NAME.match(name or ""):
            raise UserError(_("%s is not a valid jail name.", name))
        return name

    # ---- privileged actions ---------------------------------------------
    @api.model
    def run_helper(self, *args, timeout=90):
        self._check_manager()
        for arg in args:
            if not isinstance(arg, str) or "\x00" in arg or len(arg) > 1024:
                raise UserError(_("Refusing to pass an invalid argument to the Fail2ban helper."))
        cmd = [SUDO, "-n", self._helper_path(), *args]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=HELPER_ENV,
                stdin=subprocess.DEVNULL,
                check=False,
            )
        except FileNotFoundError:
            raise UserError(_("sudo is not installed on this server.")) from None
        except subprocess.TimeoutExpired:
            raise UserError(_("The Fail2ban helper did not answer within %s seconds.", timeout)) from None

        _logger.info(
            "fail2ban helper '%s' called by uid %s, exit code %s",
            args[0] if args else "", self.env.uid, proc.returncode,
        )
        if proc.returncode != 0:
            output = (proc.stderr or proc.stdout or "").strip()[-2000:]
            if "password is required" in output or "not allowed to execute" in output:
                output += "\n\n" + _(
                    "sudo refused the call. Check /etc/sudoers.d/odoo-f2b-helper and that "
                    "the Odoo service does not run with NoNewPrivileges=yes (README, step 2)."
                )
            raise UserError(_("The Fail2ban helper failed (exit code %(code)s):\n%(output)s",
                              code=proc.returncode, output=output))
        return proc.stdout
