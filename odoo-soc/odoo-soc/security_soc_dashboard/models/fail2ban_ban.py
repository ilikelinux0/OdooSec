import re

from odoo import api, fields, models

# Odoo's failed-login line ends with "login:<login> from <ip>". Greedy match +
# end anchor: a login containing " from x" can't shift what we extract.
ODOO_LOGIN = re.compile(r"login:(.*) from \S+\s*$")
MAX_LOGINS = 20


class Fail2banBan(models.Model):
    _inherit = "fail2ban.ban"

    targeted_logins = fields.Text(
        "Accounts tried", compute="_compute_targeted_logins", store=True,
        help="Odoo logins found in the log lines that caused this ban, one per line.",
    )

    @api.depends("matched_lines")
    def _compute_targeted_logins(self):
        for ban in self:
            logins = []
            for line in (ban.matched_lines or "").splitlines():
                match = ODOO_LOGIN.search(line)
                if match:
                    login = match.group(1).strip()[:100]
                    if login and login not in logins:
                        logins.append(login)
            ban.targeted_logins = "\n".join(logins[:MAX_LOGINS]) or False

    def _targeted_login_set(self):
        return {
            login.strip().lower()
            for ban in self
            for login in (ban.targeted_logins or "").splitlines()
            if login.strip()
        }
