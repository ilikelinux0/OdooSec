from datetime import datetime, time, timedelta
import pytz

from odoo import api, fields, models


class SocWorkSession(models.Model):
    _name = "soc.work.session"
    _description = "SOC Employee Work Hours & Session Tracking"
    _order = "login_at desc, id desc"

    user_id = fields.Many2one(
        "res.users",
        string="Employee",
        required=True,
        ondelete="cascade",
        index=True,
    )
    session_date = fields.Date(
        string="Date",
        compute="_compute_session_date",
        store=True,
        index=True,
    )
    login_at = fields.Datetime(string="Logged In", required=True, index=True)
    last_activity_at = fields.Datetime(string="Last Active", required=True)
    logout_at = fields.Datetime(string="Logged Out")
    worked_hours = fields.Float(
        string="Worked Hours",
        compute="_compute_hours",
        store=True,
    )
    overtime_hours = fields.Float(
        string="Overtime Hours",
        compute="_compute_hours",
        store=True,
    )
    state = fields.Selection(
        [
            ("active", "Active"),
            ("closed", "Closed"),
        ],
        string="Session State",
        default="active",
        required=True,
        index=True,
    )
    end_reason = fields.Selection(
        [
            ("active", "Active"),
            ("manual_logout", "Logged Out"),
            ("idle_timeout", "Idle Timeout"),
            ("work_hours_ended", "Work Hours Ended"),
        ],
        string="Status",
        default="active",
        required=True,
        index=True,
    )

    soc_overtime_status = fields.Selection( 
        [
            ("off", "Off"),
            ("active", "Active"),
            ("expired", "Expired"),
        ],
        string="Overtime Status",
        compute="_compute_soc_overtime_status",
        readonly=True,
    )
    soc_overtime_allowed = fields.Boolean(
        related="user_id.soc_overtime_allowed",
        string="Allow Overtime",
        readonly=False,
    )
    soc_overtime_hours = fields.Float(
        related="user_id.soc_overtime_hours",
        string="Overtime Hours Approved",
        readonly=False,
    )
    soc_overtime_until = fields.Datetime(
        related="user_id.soc_overtime_until",
        string="Overtime Valid Until",
        readonly=True,
    )

    @api.model
    def _soc_is_work_hours_enforced(self):
        raw = self.env["ir.config_parameter"].sudo().get_param(
            "security_soc_dashboard.enforce_work_hours", "True"
        )
        return str(raw).strip().lower() in ("1", "true", "yes", "on")

    @api.model
    def _soc_get_company_tz(self):
        tz_name = (
            self.env["ir.config_parameter"]
            .sudo()
            .get_param("security_soc_dashboard.work_hours_timezone", "UTC")
            or "UTC"
        ).strip()
        try:
            return pytz.timezone(tz_name)
        except Exception:
            return pytz.UTC

    @api.model
    def _soc_get_work_start_time(self):
        raw = self.env["ir.config_parameter"].sudo().get_param(
            "security_soc_dashboard.work_start_time", "9.0"
        )
        try:
            return float(raw)
        except (TypeError, ValueError):
            return 9.0

    @api.model
    def _soc_get_work_end_time(self):
        raw = self.env["ir.config_parameter"].sudo().get_param(
            "security_soc_dashboard.work_end_time", "17.5"
        )
        try:
            return float(raw)
        except (TypeError, ValueError):
            return 17.5

    @api.model
    def _soc_is_weekend_blocked(self):
        raw = self.env["ir.config_parameter"].sudo().get_param(
            "security_soc_dashboard.block_weekend_access", "True"
        )
        return str(raw).strip().lower() in ("1", "true", "yes", "on")

    @api.model
    def _soc_get_idle_timeout_minutes(self):
        raw = self.env["ir.config_parameter"].sudo().get_param(
            "security_soc_dashboard.idle_timeout_minutes", "30"
        )
        try:
            return max(1, int(raw))
        except (TypeError, ValueError):
            return 30

    @api.model
    def _soc_get_activity_interval_minutes(self):
        raw = self.env["ir.config_parameter"].sudo().get_param(
            "security_soc_dashboard.activity_check_interval_minutes", "5"
        )
        try:
            return max(1, int(raw))
        except (TypeError, ValueError):
            return 5

    @api.model
    def _soc_get_outside_reason(self, dt_utc=None):
        dt_utc = dt_utc or fields.Datetime.now()
        tz = self._soc_get_company_tz()
        local_dt = pytz.UTC.localize(dt_utc).astimezone(tz)

        if self._soc_is_weekend_blocked() and local_dt.weekday() in (5, 6):
            return "weekend"

        start_float = self._soc_get_work_start_time()
        end_float = self._soc_get_work_end_time()
        current_float = local_dt.hour + (local_dt.minute / 60.0) + (local_dt.second / 3600.0)

        if current_float < start_float:
            return "before_start"
        if current_float >= end_float:
            return "after_end"
        return False

    @api.model
    def _soc_is_after_work_hours(self, dt_utc=None):
        return bool(self._soc_get_outside_reason(dt_utc))

    @api.depends("login_at")
    def _compute_session_date(self):
        tz = self._soc_get_company_tz()
        for rec in self:
            if rec.login_at:
                local_dt = pytz.UTC.localize(rec.login_at).astimezone(tz)
                rec.session_date = local_dt.date()
            else:
                rec.session_date = False

    @api.depends("login_at", "last_activity_at", "logout_at", "state")
    def _compute_hours(self):
        enforced = self._soc_is_work_hours_enforced()
        tz = self._soc_get_company_tz()
        start_float = self._soc_get_work_start_time()
        end_float = self._soc_get_work_end_time()
        block_weekend = self._soc_is_weekend_blocked()

        start_h = int(start_float)
        start_m = int(round((start_float - start_h) * 60))
        if start_m >= 60:
            start_h += 1
            start_m = 0

        end_h = int(end_float)
        end_m = int(round((end_float - end_h) * 60))
        if end_m >= 60:
            end_h += 1
            end_m = 0

        for rec in self:
            if not rec.login_at:
                rec.worked_hours = 0.0
                rec.overtime_hours = 0.0
                continue

            end_at = rec.logout_at or rec.last_activity_at or rec.login_at
            if end_at < rec.login_at:
                end_at = rec.login_at

            total_seconds = (end_at - rec.login_at).total_seconds()
            rec.worked_hours = round(total_seconds / 3600.0, 4)

            if not enforced or total_seconds <= 0:
                rec.overtime_hours = 0.0
                continue

            local_start = pytz.UTC.localize(rec.login_at).astimezone(tz)
            local_end = pytz.UTC.localize(end_at).astimezone(tz)

            regular_seconds = 0.0
            current_day = local_start.date()
            last_day = local_end.date()

            while current_day <= last_day:
                if not (block_weekend and current_day.weekday() in (5, 6)):
                    reg_start = tz.localize(
                        datetime.combine(current_day, time(min(start_h, 23), start_m))
                    )
                    if end_h >= 24:
                        reg_end = tz.localize(
                            datetime.combine(current_day + timedelta(days=1), time(0, 0))
                        )
                    else:
                        reg_end = tz.localize(
                            datetime.combine(current_day, time(end_h, end_m))
                        )

                    overlap_start = max(local_start, reg_start)
                    overlap_end = min(local_end, reg_end)
                    if overlap_end > overlap_start:
                        regular_seconds += (overlap_end - overlap_start).total_seconds()
                current_day += timedelta(days=1)

            overtime_seconds = max(0.0, total_seconds - regular_seconds)
            rec.overtime_hours = round(overtime_seconds / 3600.0, 4)

    def action_revoke_overtime(self):
        for rec in self:
            if rec.state == "active" and rec.user_id:
                rec.user_id.action_revoke_overtime()

    @api.depends(
        "state",
        "user_id.soc_overtime_status",
        "user_id.soc_overtime_allowed",
        "user_id.soc_overtime_hours",
        "user_id.soc_overtime_until",
    )
    def _compute_soc_overtime_status(self):
        for rec in self:
            if rec.state == "active" and rec.user_id:
                rec.soc_overtime_status = rec.user_id.soc_overtime_status or "off"
            else:
                rec.soc_overtime_status = "off"

    @api.model
    def _soc_start_session(self, uid, force_new=False):
        if not uid:
            return self.browse()
        now = fields.Datetime.now()
        idle_minutes = self._soc_get_idle_timeout_minutes()
        idle_cutoff = now - timedelta(minutes=idle_minutes)

        active_sessions = self.sudo().search(
            [("user_id", "=", uid), ("state", "=", "active")],
            order="login_at desc, id desc",
        )
        if active_sessions:
            latest = active_sessions[0]
            last_act = latest.last_activity_at or latest.login_at
            if not force_new and last_act and last_act >= idle_cutoff:
                if len(active_sessions) > 1:
                    for extra in active_sessions[1:]:
                        extra.write({
                            "state": "closed",
                            "end_reason": "manual_logout",
                            "logout_at": extra.last_activity_at or extra.login_at or now,
                        })
                return latest
            for sess in active_sessions:
                is_idle = bool((sess.last_activity_at or sess.login_at) and (sess.last_activity_at or sess.login_at) < idle_cutoff)
                sess.write({
                    "state": "closed",
                    "end_reason": "idle_timeout" if is_idle else "manual_logout",
                    "logout_at": (sess.last_activity_at or sess.login_at or now) if is_idle else now,
                })

        return self.sudo().create({
            "user_id": uid,
            "login_at": now,
            "last_activity_at": now,
            "state": "active",
            "end_reason": "active",
        })

    @api.model
    def _soc_close_active_sessions(self, uid, reason="manual_logout"):
        if not uid:
            return
        now = fields.Datetime.now()
        sessions = self.sudo().search([("user_id", "=", uid), ("state", "=", "active")])
        for session in sessions:
            close_at = now
            if reason == "idle_timeout" and session.last_activity_at:
                close_at = session.last_activity_at
            session.write({
                "state": "closed",
                "end_reason": reason,
                "logout_at": close_at,
            })

    @api.model
    def _cron_close_idle_sessions(self):
        now = fields.Datetime.now()
        idle_minutes = self._soc_get_idle_timeout_minutes()
        idle_cutoff = now - timedelta(minutes=idle_minutes)
        Users = self.env["res.users"]

        active_sessions = self.sudo().search([("state", "=", "active")])
        for session in active_sessions:
            last_act = session.last_activity_at or session.login_at
            if last_act and last_act < idle_cutoff:
                session.write({
                    "state": "closed",
                    "end_reason": "idle_timeout",
                    "logout_at": last_act,
                })
                continue

            if session.user_id and not Users._soc_check_work_hours_access(session.user_id.id, env=self.env):
                session.write({
                    "state": "closed",
                    "end_reason": "work_hours_ended",
                    "logout_at": now,
                })
