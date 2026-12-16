import logging

from odoo import http
from odoo.addons.web.controllers.session import Session
from odoo.http import request

_logger = logging.getLogger(__name__)


class SocSessionController(Session):
    @http.route("/web/session/logout", type="http", auth="none")
    def logout(self, redirect="/web"):
        uid = request.session.uid if (request and request.session) else False
        if uid:
            try:
                request.env["soc.work.session"].sudo()._soc_close_active_sessions(
                    uid, reason="manual_logout"
                )
            except Exception:
                _logger.exception("SOC: failed to stamp manual logout for uid %s", uid)
        return super().logout(redirect=redirect)
