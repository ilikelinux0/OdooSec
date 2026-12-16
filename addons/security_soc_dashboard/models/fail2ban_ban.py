import re

from odoo import _, api, fields, models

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

    def action_ask_agent(self):
        self.ensure_one()
        dashboard = self.env["soc.dashboard"]
        ip = dashboard._safe_ip(self.ip)
        question = (_("Investigate the banned IP %(ip)s (ban #%(id)s): what did it try, and did it get in "
                      "anywhere?", ip=ip, id=self.id) if ip else
                    _("Investigate Fail2ban ban #%s: what did it try, and did it get in anywhere?", self.id))
        return dashboard._ask_agent_action(question)
