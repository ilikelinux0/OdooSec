import logging

from odoo import models
from odoo.http import request

_logger = logging.getLogger(__name__)


class ResUsers(models.Model):
    _inherit = "res.users"

    def _update_last_login(self):
        # Called by Odoo after the password check succeeds (web login and RPC).
        # With 2FA enabled this fires before the second factor, which is what we
        # want: "password accepted from a banned IP" is the signal.
        result = super()._update_last_login()
        for user in self:
            try:
                with self.env.cr.savepoint():
                    user._soc_record_login()
            except Exception:  # never break a login because of monitoring
                _logger.exception("SOC: could not record the login of user %s", user.id)
        return result

    def _soc_record_login(self):
        self.ensure_one()
        ip = user_agent = False
        if request:
            # Correct behind nginx only with proxy_mode = True in odoo.conf.
            ip = request.httprequest.remote_addr or False
            agent = request.httprequest.user_agent
            user_agent = (agent.string or "")[:255] if agent else False
        self.env["soc.login.event"].sudo().create({
            "user_id": self.id,
            "login": self.login,
            "ip": ip,
            "user_agent": user_agent,
        })
