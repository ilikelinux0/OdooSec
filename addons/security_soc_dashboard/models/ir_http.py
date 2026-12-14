from datetime import timedelta
import logging

from odoo import SUPERUSER_ID, api, fields, models
from odoo.http import SessionExpiredException, request

_logger = logging.getLogger(__name__)

BACKGROUND_PATH_PREFIXES = (
    "/longpolling",
    "/bus/",
    "/web/dataset/call_kw/soc.dashboard/",
)


class IrHttp(models.AbstractModel):
    _inherit = "ir.http"

    @classmethod
    def _auth_method_user(cls):
        super()._auth_method_user()
        uid = request.env.uid if request else False
        if not uid or uid == SUPERUSER_ID:
            return

        ip = request.httprequest.remote_addr if (request and request.httprequest) else False
        Users = request.env["res.users"]
        user = Users.sudo().browse(uid).exists()
        login = user.login if user else False

        # 1. Enforce network access restriction
        if ip and not Users._soc_check_network_access(uid, ip, env=request.env):
            cls._soc_log_session_kick(uid, login, ip, reason="outside_network")
            cls._soc_close_work_session_in_new_cursor(uid, reason="work_hours_ended")
            _logger.info(
                "SOC: kicking active session for user %s (%s) from IP %s (access expired or outside network)",
                login,
                uid,
                ip,
            )
            request.session.logout(keep_db=True)
            raise SessionExpiredException("Temporary remote access expired or IP is outside company network.")

        # 2. Track active work session, idle timeout, and work-hours/weekend cutoff for internal employees
        if user and not user.share:
            cls._soc_enforce_work_session(uid, login, ip)

    @classmethod
    def _soc_is_interactive_request(cls):
        if not request or not request.httprequest:
            return False
        path = request.httprequest.path or ""
        return not any(path.startswith(prefix) for prefix in BACKGROUND_PATH_PREFIXES)

    @classmethod
    def _soc_enforce_work_session(cls, uid, login, ip):
        Users = request.env["res.users"]
        WorkSession = request.env["soc.work.session"].sudo()
        now = fields.Datetime.now()
        idle_minutes = WorkSession._soc_get_idle_timeout_minutes()
        interval_minutes = WorkSession._soc_get_activity_interval_minutes()
        is_interactive = cls._soc_is_interactive_request()

        active_session = WorkSession.search(
            [("user_id", "=", uid), ("state", "=", "active")],
            order="login_at desc, id desc",
            limit=1,
        )

        if active_session:
            last_act = active_session.last_activity_at or active_session.login_at
            if last_act and (now - last_act) > timedelta(minutes=idle_minutes):
                cls._soc_close_work_session_in_new_cursor(uid, reason="idle_timeout")
                _logger.info("SOC: logging out user %s (%s) due to %sm inactivity", login, uid, idle_minutes)
                request.session.logout(keep_db=True)
                raise SessionExpiredException("Session closed due to inactivity.")
        else:
            last_closed = WorkSession.search(
                [("user_id", "=", uid), ("state", "=", "closed")],
                order="logout_at desc, id desc",
                limit=1,
            )
            if last_closed and last_closed.end_reason == "idle_timeout":
                newer_login = request.env["soc.login.event"].sudo().search_count([
                    ("user_id", "=", uid),
                    ("status", "=", "allowed"),
                    ("event_time", ">", last_closed.logout_at),
                ])
                if not newer_login:
                    request.session.logout(keep_db=True)
                    raise SessionExpiredException("Session closed due to inactivity.")

        # Enforce Work Start/End Time, Weekend Access & Overtime approval (admins/managers are exempt)
        work_denial = Users._soc_get_work_hours_denial_reason(uid, env=request.env)
        if work_denial:
            cls._soc_close_work_session_in_new_cursor(uid, reason="work_hours_ended")
            if ip:
                cls._soc_log_session_kick(
                    uid,
                    login,
                    ip,
                    reason=("outside_weekend" if work_denial == "weekend" else "outside_work_hours"),
                )
            _logger.info("SOC: logging out user %s (%s) due to work-hours/weekend restriction", login, uid)
            request.session.logout(keep_db=True)
            raise SessionExpiredException(
                "Weekend access is restricted. Overtime approval is required."
                if work_denial == "weekend"
                else "Outside regular work hours. Overtime approval is required."
            )

        if not active_session:
            cls._soc_start_work_session_in_new_cursor(uid)
        elif is_interactive:
            last_act = active_session.last_activity_at or active_session.login_at
            if not last_act or (now - last_act) >= timedelta(minutes=interval_minutes):
                cls._soc_touch_work_session_in_new_cursor(active_session.id, now)

    @classmethod
    def _soc_start_work_session_in_new_cursor(cls, uid):
        try:
            with cls.pool.cursor() as cr:
                env = api.Environment(cr, SUPERUSER_ID, {})
                env["soc.work.session"]._soc_start_session(uid)
                cr.commit()
        except Exception:
            _logger.exception("SOC: failed to start work session for uid %s", uid)

    @classmethod
    def _soc_touch_work_session_in_new_cursor(cls, session_id, stamp):
        try:
            with cls.pool.cursor() as cr:
                env = api.Environment(cr, SUPERUSER_ID, {})
                session = env["soc.work.session"].browse(session_id).exists()
                if session and session.state == "active":
                    session.write({"last_activity_at": stamp})
                    cr.commit()
        except Exception:
            _logger.exception("SOC: failed to update last_activity_at for session %s", session_id)

    @classmethod
    def _soc_close_work_session_in_new_cursor(cls, uid, reason):
        try:
            with cls.pool.cursor() as cr:
                env = api.Environment(cr, SUPERUSER_ID, {})
                env["soc.work.session"]._soc_close_active_sessions(uid, reason=reason)
                cr.commit()
        except Exception:
            _logger.exception("SOC: failed to close work session for uid %s", uid)

    @classmethod
    def _soc_log_session_kick(cls, uid, login, ip, reason="outside_network"):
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
                    ("reason", "=", reason),
                    ("event_time", ">=", cutoff),
                ])
                if not recent:
                    env["soc.login.event"].create({
                        "user_id": uid,
                        "login": login,
                        "ip": ip,
                        "user_agent": user_agent,
                        "status": "blocked",
                        "reason": reason,
                    })
                    cr.commit()
        except Exception:
            _logger.exception("SOC: could not record session kick event for user %s", login)
