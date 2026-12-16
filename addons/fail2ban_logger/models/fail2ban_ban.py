import logging
import time
from datetime import timedelta

from odoo import _, api, fields, models
from odoo.exceptions import AccessError, UserError

from ..lib.f2b_sqlite import Fail2banDbError, ts_to_datetime

_logger = logging.getLogger(__name__)

WATERMARK_PARAM = "fail2ban_logger.last_ban_ts"
VIEWER_GROUP = "fail2ban_logger.group_fail2ban_viewer"
MANAGER_GROUP = "fail2ban_logger.group_fail2ban_manager"
SYNC_LOCK_ID = 46_206_001  # arbitrary; only has to be unique among advisory locks


class Fail2banBan(models.Model):
    _name = "fail2ban.ban"
    _description = "Fail2ban ban"
    _order = "banned_at desc, id desc"
    _rec_name = "ip"

    # Imported evidence: no group gets write access (see ir.model.access.csv);
    # the import job and the unban action write with sudo().
    ip = fields.Char("IP address", required=True, index=True, readonly=True)
    jail = fields.Char(required=True, index=True, readonly=True)
    banned_ts = fields.Integer("Ban time (epoch)", required=True, index=True, readonly=True)
    banned_at = fields.Datetime("Banned at", required=True, index=True, readonly=True)
    ban_duration = fields.Integer(
        "Ban length (s)", readonly=True,
        help="-1 means permanent. 0 means unknown (Fail2ban older than 0.11).",
    )
    expires_at = fields.Datetime("Expires at", compute="_compute_expires_at", store=True)
    ban_count = fields.Integer(
        "Times banned", default=1, readonly=True,
        help="How many times Fail2ban has banned this address in this jail (drives incremental ban length).",
    )
    failure_count = fields.Integer("Failures", readonly=True)
    matched_lines = fields.Text("Matched log lines", readonly=True)
    is_active = fields.Boolean("Currently banned", index=True, readonly=True)
    unbanned_at = fields.Datetime("Unbanned at", readonly=True)
    unbanned_by_id = fields.Many2one("res.users", string="Unbanned by", readonly=True)

    _sql_constraints = [
        ("ban_unique", "unique(jail, ip, banned_ts)", "This ban has already been imported."),
    ]

    @api.depends("banned_at", "ban_duration")
    def _compute_expires_at(self):
        for ban in self:
            if ban.banned_at and ban.ban_duration and ban.ban_duration > 0:
                ban.expires_at = ban.banned_at + timedelta(seconds=ban.ban_duration)
            else:
                ban.expires_at = False

    # ------------------------------------------------------------------
    # Import
    # ------------------------------------------------------------------
    @api.model
    def _prepare_ban_vals(self, row, now_ts):
        """Hook: other modules can extend this to enrich imported bans."""
        duration = row["bantime"]
        active = duration is not None and (duration < 0 or row["timeofban"] + duration > now_ts)
        return {
            "ip": row["ip"],
            "jail": row["jail"],
            "banned_ts": row["timeofban"],
            "banned_at": ts_to_datetime(row["timeofban"]),
            "ban_duration": duration if duration is not None else 0,
            "ban_count": row["bancount"],
            "failure_count": row["failures"],
            "matched_lines": row["matches"],
            "is_active": active,
        }

    @api.model
    def _cron_sync(self, raise_errors=False):
        """Copy new rows from Fail2ban's `bans` table and refresh which bans are in force.

        Idempotent: a watermark (last timeofban seen) plus the unique constraint.
        Rows from the watermark second are re-read and skipped if already present.
        """
        cr = self.env.cr
        cr.execute("SELECT pg_try_advisory_xact_lock(%s)", (SYNC_LOCK_ID,))
        if not cr.fetchone()[0]:
            _logger.info("Fail2ban import already running in another transaction; skipping.")
            return 0

        bridge = self.env["fail2ban.bridge"]
        icp = self.env["ir.config_parameter"].sudo()
        since_ts = int(icp.get_param(WATERMARK_PARAM, "0") or 0)
        now_ts = int(time.time())
        try:
            rows = bridge.fetch_bans(since_ts=since_ts)
            active_pairs = bridge.fetch_active_bans(now_ts=now_ts)
        except Fail2banDbError as err:
            if raise_errors:
                raise UserError(str(err)) from err
            _logger.warning("Fail2ban import skipped: %s", err)
            return 0

        Ban = self.sudo()
        existing = {
            (r["jail"], r["ip"], r["banned_ts"])
            for r in Ban.search_read([("banned_ts", ">=", since_ts)], ["jail", "ip", "banned_ts"])
        }
        vals_list = []
        for row in rows:
            key = (row["jail"], row["ip"], row["timeofban"])
            if key in existing:
                continue
            existing.add(key)
            vals_list.append(self._prepare_ban_vals(row, now_ts))
        if vals_list:
            Ban.create(vals_list)
        if rows:
            icp.set_param(WATERMARK_PARAM, str(max(r["timeofban"] for r in rows)))
        self._refresh_active_state(active_pairs)
        if vals_list:
            _logger.info("Imported %s Fail2ban bans.", len(vals_list))
        return len(vals_list)

    @api.model
    def _refresh_active_state(self, active_pairs):
        Ban = self.sudo()
        if active_pairs is None:
            # Old Fail2ban without a `bips` table: fall back to expiry times.
            Ban.search([
                ("is_active", "=", True),
                ("expires_at", "!=", False),
                ("expires_at", "<=", fields.Datetime.now()),
            ]).write({"is_active": False})
            return
        # Keep at most one active record (the latest ban) per active (jail, ip).
        latest_active_ids = set()
        for jail, ip in active_pairs:
            latest = Ban.search([("jail", "=", jail), ("ip", "=", ip)], order="banned_ts desc, id desc", limit=1)
            if latest:
                latest_active_ids.add(latest.id)
                if not latest.is_active:
                    latest.write({"is_active": True})
        stale = Ban.search([("is_active", "=", True), ("id", "not in", list(latest_active_ids))])
        if stale:
            stale.write({"is_active": False})

    # ------------------------------------------------------------------
    # Buttons
    # ------------------------------------------------------------------
    def action_sync_now(self):
        if not self.env.su and not self.env.user.has_group(VIEWER_GROUP):
            raise AccessError(_("Only Fail2ban viewers can import bans."))
        count = self.env["fail2ban.ban"]._cron_sync(raise_errors=True)
        return {
            "type": "ir.actions.client",
            "tag": "display_notification",
            "params": {
                "title": _("Fail2ban"),
                "message": _("%s new bans imported.", count),
                "type": "success",
                "next": {"type": "ir.actions.client", "tag": "reload"},
            },
        }

    def action_unban(self):
        if not self.env.user.has_group(MANAGER_GROUP):
            raise AccessError(_("Only Fail2ban managers can remove bans."))
        bridge = self.env["fail2ban.bridge"]
        done = set()
        for ban in self.filtered("is_active"):
            pair = (ban.jail, ban.ip)
            if pair in done:
                continue
            bridge.run_helper("unban", bridge.check_jail(ban.jail), bridge.normalize_ip(ban.ip))
            done.add(pair)
            self.sudo().search([("jail", "=", ban.jail), ("ip", "=", ban.ip), ("is_active", "=", True)]).write({
                "is_active": False,
                "unbanned_at": fields.Datetime.now(),
                "unbanned_by_id": self.env.uid,
            })
            _logger.info("User %s unbanned %s from jail %s", self.env.user.login, ban.ip, ban.jail)
        return True
