"""Actions the SOC Agent wants to take, waiting for a SOC Manager's decision.

The agent never executes anything. Its "propose_*" tools call _create_proposal(),
which validates the parameters and stores a pending record. Only a SOC Manager can
approve; approval runs the module's own methods as that manager, so every existing
permission and anti-lockout check applies.

The summary an approver reads is built here from the validated parameters, never from
text the model wrote: a prompt injection can colour the rationale, not the action.
"""
import json
import logging
from datetime import timedelta
from html import escape

from odoo import _, api, fields, models
from odoo.exceptions import AccessError, UserError

_logger = logging.getLogger(__name__)

PARAM = "security_soc_dashboard."
MANAGER_GROUP = "security_soc_dashboard.group_soc_manager"
EXPIRY = timedelta(hours=24)
ACTION_TYPES = [
    ("block_ip", "Block IP address"),
    ("alert_state", "Change alert state"),
    ("revoke_remote_access", "Revoke remote access"),
    ("sync_and_correlate", "Import bans and correlate"),
]
ALERT_STATES = {"acknowledged": "Acknowledge", "closed": "Close"}


class SocAgentProposal(models.Model):
    _name = "soc.agent.proposal"
    _description = "SOC Agent proposed action"
    _inherit = ["mail.thread", "mail.activity.mixin"]
    _order = "id desc"
    _rec_name = "summary"

    action_type = fields.Selection(ACTION_TYPES, required=True, readonly=True)
    params = fields.Text(required=True, readonly=True, default="{}")
    summary = fields.Char(compute="_compute_summary", store=True)
    rationale = fields.Text("Agent's reasoning (unverified)", readonly=True)
    state = fields.Selection(
        [("pending", "Waiting for approval"), ("executed", "Executed"), ("rejected", "Rejected"),
         ("failed", "Failed")],
        required=True, default="pending", readonly=True, index=True, tracking=True,
    )
    requested_by_id = fields.Many2one("res.users", readonly=True, default=lambda self: self.env.user)
    decided_by_id = fields.Many2one("res.users", string="Decided by", readonly=True)
    decided_at = fields.Datetime(readonly=True)
    expires_at = fields.Datetime(readonly=True, default=lambda self: fields.Datetime.now() + EXPIRY)
    is_expired = fields.Boolean(compute="_compute_is_expired")
    result = fields.Text(readonly=True)

    # ------------------------------------------------------------------
    # Summary (server-built)
    # ------------------------------------------------------------------
    def _params_dict(self):
        try:
            return json.loads(self.params or "{}")
        except ValueError:
            return {}

    @api.depends("action_type", "params")
    def _compute_summary(self):
        for proposal in self:
            p = proposal._params_dict()
            if proposal.action_type == "block_ip":
                proposal.summary = _("Ban %(ip)s in Fail2ban jail %(jail)s", ip=p.get("ip"), jail=p.get("jail"))
            elif proposal.action_type == "alert_state":
                ids = ", ".join(f"#{i}" for i in p.get("alert_ids", []))
                proposal.summary = _("%(verb)s alert(s) %(ids)s",
                                     verb=ALERT_STATES.get(p.get("state"), "?"), ids=ids)
            elif proposal.action_type == "revoke_remote_access":
                proposal.summary = _("Revoke temporary remote access of %s", p.get("login"))
            elif proposal.action_type == "sync_and_correlate":
                proposal.summary = _("Import Fail2ban bans and run correlation now")
            else:
                proposal.summary = False

    def _compute_is_expired(self):
        now = fields.Datetime.now()
        for proposal in self:
            proposal.is_expired = proposal.state == "pending" and bool(proposal.expires_at) and proposal.expires_at < now

    # ------------------------------------------------------------------
    # Creation (called by the agent's propose_* tools)
    # ------------------------------------------------------------------
    @api.model
    def _validate_params(self, action_type, params):
        """Return the canonical params for action_type, or raise UserError."""
        params = params if isinstance(params, dict) else {}
        if action_type == "block_ip":
            jail = self.env["ir.config_parameter"].sudo().get_param(PARAM + "block_jail", "odoo-login")
            bridge = self.env["fail2ban.bridge"]
            return {"ip": bridge.normalize_ip(str(params.get("ip") or "")), "jail": bridge.check_jail(jail)}
        if action_type == "alert_state":
            state = params.get("state")
            if state not in ALERT_STATES:
                raise UserError(_("Alert state must be one of: %s", ", ".join(ALERT_STATES)))
            try:
                ids = sorted({int(i) for i in params.get("alert_ids") or []})
            except (TypeError, ValueError):
                raise UserError(_("alert_ids must be a list of alert numbers.")) from None
            alerts = self.env["soc.alert"].browse(ids).exists()
            if not ids or len(alerts) != len(ids):
                raise UserError(_("Unknown alert id(s): %s", ids))
            return {"alert_ids": ids, "state": state}
        if action_type == "revoke_remote_access":
            login = str(params.get("login") or "").strip()
            user = self.env["res.users"].sudo().with_context(active_test=False).search([("login", "=", login)], limit=1)
            if not user:
                raise UserError(_("No user with login %s.", login))
            return {"login": user.login}
        if action_type == "sync_and_correlate":
            return {}
        raise UserError(_("The agent cannot propose '%s'.", action_type))

    @api.model
    def _create_proposal(self, action_type, params, rationale):
        if not self.env.user.has_group("security_soc_dashboard.group_soc_analyst"):
            raise AccessError(_("Only SOC users can raise agent proposals."))
        clean = self._validate_params(action_type, params)
        proposal = self.sudo().create({
            "action_type": action_type,
            "params": json.dumps(clean, sort_keys=True),
            "rationale": (rationale or "")[:2000],
            "requested_by_id": self.env.uid,
        })
        try:
            with self.env.cr.savepoint():
                proposal._notify_managers()
        except Exception:
            _logger.exception("SOC Agent: could not notify managers about proposal %s", proposal.id)
        return proposal.with_env(self.env)

    def _notify_managers(self):
        self.ensure_one()
        group = self.env.ref(MANAGER_GROUP, raise_if_not_found=False)
        todo = self.env.ref("mail.mail_activity_data_todo", raise_if_not_found=False)
        if not group or not todo:
            return
        model_id = self.env["ir.model"]._get_id(self._name)
        note = _("Requested by <b>%(user)s</b> through the SOC Agent.<br/>Action: <b>%(summary)s</b>") % {
            "user": escape(self.requested_by_id.display_name or ""), "summary": escape(self.summary or ""),
        }
        for manager in group.users.filtered(lambda u: u.active and not u.share):
            self.env["mail.activity"].sudo().create({
                "res_model_id": model_id,
                "res_id": self.id,
                "activity_type_id": todo.id,
                "user_id": manager.id,
                "date_deadline": fields.Date.context_today(self),
                "summary": _("SOC Agent proposal: %s", self.summary),
                "note": note,
            })

    # ------------------------------------------------------------------
    # Decisions
    # ------------------------------------------------------------------
    def _check_decidable(self):
        if not self.env.user.has_group(MANAGER_GROUP):
            raise AccessError(_("Only a SOC Manager can approve or reject agent proposals."))
        for proposal in self:
            if proposal.state != "pending":
                raise UserError(_("Proposal #%s was already decided.", proposal.id))
            if proposal.is_expired:
                raise UserError(_("Proposal #%s expired; ask the agent again.", proposal.id))

    def _close_activities(self):
        self.sudo().activity_ids.action_feedback(feedback=_("Decided"))

    def action_reject(self):
        self._check_decidable()
        self.sudo().write({"state": "rejected", "decided_by_id": self.env.uid, "decided_at": fields.Datetime.now()})
        self._close_activities()
        return True

    def action_approve(self):
        self._check_decidable()
        for proposal in self:
            vals = {"decided_by_id": self.env.uid, "decided_at": fields.Datetime.now()}
            try:
                with self.env.cr.savepoint():
                    vals["result"] = proposal._execute() or _("Done.")
                    vals["state"] = "executed"
            except (UserError, AccessError) as exc:
                vals.update(state="failed", result=str(exc.args[0] if exc.args else exc))
            except Exception as exc:  # noqa: BLE001 - recorded on the proposal and logged
                _logger.exception("SOC Agent: proposal %s failed", proposal.id)
                vals.update(state="failed", result=str(exc))
            proposal.sudo().write(vals)
        self._close_activities()
        return True

    def _execute(self):
        """Run the approved action as the approving manager. Returns a result message."""
        self.ensure_one()
        p = self._params_dict()
        if self.action_type == "block_ip":
            bridge = self.env["fail2ban.bridge"]
            output = bridge.run_helper("ban", bridge.check_jail(p["jail"]), bridge.normalize_ip(p["ip"]))
            return _("Fail2ban jail %(jail)s now blocks %(ip)s. %(out)s", jail=p["jail"], ip=p["ip"],
                     out=(output or "").strip()[:500])
        if self.action_type == "alert_state":
            alerts = self.env["soc.alert"].browse(p["alert_ids"]).exists()
            if p["state"] == "closed":
                alerts.action_close()
            else:
                alerts.action_acknowledge()
            return _("%(count)s alert(s) set to %(state)s.", count=len(alerts), state=p["state"])
        if self.action_type == "revoke_remote_access":
            user = self.env["res.users"].with_context(active_test=False).search([("login", "=", p["login"])], limit=1)
            if not user:
                raise UserError(_("User %s no longer exists.", p["login"]))
            user.action_revoke_remote_access()
            return _("Remote access of %s revoked.", p["login"])
        if self.action_type == "sync_and_correlate":
            imported = self.env["fail2ban.ban"]._cron_sync(raise_errors=True)
            created = self.env["soc.alert"]._cron_correlate()
            return _("%(bans)s new bans imported, %(alerts)s new alerts.", bans=imported or 0, alerts=created or 0)
        raise UserError(_("Unknown action type."))

    # ------------------------------------------------------------------
    # Panel
    # ------------------------------------------------------------------
    def to_panel_dict(self):
        self.ensure_one()
        is_manager = self.env.user.has_group(MANAGER_GROUP)
        return {
            "id": self.id,
            "summary": self.summary,
            "rationale": self.rationale or "",
            "state": "expired" if self.is_expired else self.state,
            "result": self.result or "",
            "decided_by": self.decided_by_id.display_name or "",
            "can_decide": is_manager and self.state == "pending" and not self.is_expired,
        }
