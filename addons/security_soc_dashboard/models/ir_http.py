from datetime import timedelta
import logging

from odoo import SUPERUSER_ID, api, fields, models
from odoo.http import SessionExpiredException, request

_logger = logging.getLogger(__name__)


class IrHttp(models.AbstractModel):
    _inherit = "ir.http"

    @classmethod
    def _auth_method_user(cls):
        super()._auth_method_user()
        uid = request.env.uid if request else False
        ip = request.httprequest.remote_addr if (request and request.httprequest) else False
        if not uid or uid == SUPERUSER_ID or not ip:
            return

        Users = request.env["res.users"]
        if not Users._soc_check_network_access(uid, ip, env=request.env):
            user = Users.sudo().browse(uid).exists()
            login = user.login if user else False
            cls._soc_log_session_kick(uid, login, ip)
            _logger.info(
                "SOC: kicking active session for user %s (%s) from IP %s (access expired or outside network)",
                login,
                uid,
                ip,
            )
            request.session.logout(keep_db=True)
            raise SessionExpiredException("Temporary remote access expired or IP is outside company network.")

    @classmethod
    def _soc_log_session_kick(cls, uid, login, ip):
        user_agent = False
        if request and request.httprequest and request.httprequest.user_agent:
            user_agent = (request.httprequest.user_agent.string or "")[:255]
        try:
            with cls.pool.cursor() as cr:
                env = api.Environment(cr, SUPERUSER_ID, {})
                cutoff = fields.Datetime.now() - timedelta(minutes=1)
                recent = env["soc.login.event"].search_count([
                    ("user_id", "=", uid),
                    ("ip", "=", ip),
                    ("status", "=", "blocked"),
                    ("reason", "=", "outside_network"),
                    ("event_time", ">=", cutoff),
                ])
                if not recent:
                    env["soc.login.event"].create({
                        "user_id": uid,
                        "login": login,
                        "ip": ip,
                        "user_agent": user_agent,
                        "status": "blocked",
                        "reason": "outside_network",
                    })
                    cr.commit()
        except Exception:
            _logger.exception("SOC: could not record session kick event for user %s", login)