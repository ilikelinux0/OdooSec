"""The functions the SOC Agent may call.

Read tools run as the chatting user (no sudo), so the agent sees exactly what that
user can see. Propose tools only create soc.agent.proposal records; nothing here
changes security state. Strings that attackers control (log lines, user agents,
logins) are truncated before they reach the model.
"""
import logging
from collections import Counter
from datetime import timedelta

from odoo import _, api, fields, models
from odoo.exceptions import AccessError, UserError

_logger = logging.getLogger(__name__)

MAX_STR = 300
MAX_ROWS = 50
TIMELINE_ROWS = 100
BASELINE_ROWS = 1000


def _t(value, limit=MAX_STR):
    if value in (False, None):
        return ""
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "…"


def _dt(value):
    return fields.Datetime.to_string(value) if value else ""


def _int(value, default, low=1, high=MAX_ROWS * 20):
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def _schema(properties=None, required=None):
    schema = {"type": "object", "properties": properties or {}}
    if required:
        schema["required"] = required
    return schema


STR = {"type": "string"}
INT = {"type": "integer"}
RATIONALE = {"type": "string", "description": "Why this action is needed, citing the evidence you found."}


class SocAgentTools(models.AbstractModel):
    _name = "soc.agent.tools"
    _description = "SOC Agent tools"

    # ------------------------------------------------------------------
    # Declarations (Gemini functionDeclarations)
    # ------------------------------------------------------------------
    @api.model
    def _declarations(self):
        return [
            {"name": "get_dashboard_summary",
             "description": "Key numbers for the last N days: open alerts, bans, attacker IPs, logins, blocked "
                            "logins, sensitive changes, deletions, and the top attacker IPs and targeted accounts.",
             "parameters": _schema({"period_days": {"type": "integer", "description": "1, 7 or 30"}})},
            {"name": "search_alerts",
             "description": "List correlated security alerts, newest and most severe first.",
             "parameters": _schema({
                 "state": {"type": "string", "enum": ["new", "acknowledged", "closed", "open"],
                           "description": "'open' means not closed"},
                 "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
                 "rule": {"type": "string", "enum": ["banned_ip_login", "targeted_account_new_ip", "mass_deletion"]},
                 "limit": INT})},
            {"name": "get_alert",
             "description": "Full detail of one alert with its linked logins, Fail2ban bans and audit log entries.",
             "parameters": _schema({"alert_id": INT}, ["alert_id"])},
            {"name": "investigate_ip",
             "description": "Everything known about an IP address: bans (jails, failures), logins, alerts, country.",
             "parameters": _schema({"ip": STR}, ["ip"])},
            {"name": "investigate_user",
             "description": "Everything known about an account by login: recent logins and IPs, countries, "
                            "sensitive changes, alerts, remote-access status and 2FA.",
             "parameters": _schema({"login": STR}, ["login"])},
            {"name": "search_login_events",
             "description": "Login events (allowed and blocked) filtered by login, IP or status.",
             "parameters": _schema({
                 "login": STR, "ip": STR,
                 "status": {"type": "string", "enum": ["allowed", "blocked"]},
                 "since_hours": INT, "limit": INT})},
            {"name": "search_audit_logs",
             "description": "Audit log entries (create/write/unlink on records) filtered by user login, model or method.",
             "parameters": _schema({
                 "login": STR, "model": {"type": "string", "description": "technical model, e.g. res.partner"},
                 "method": {"type": "string", "enum": ["create", "write", "unlink"]},
                 "since_hours": INT, "limit": INT})},
            {"name": "list_active_bans",
             "description": "IP addresses Fail2ban is currently banning.",
             "parameters": _schema({"limit": INT})},
            {"name": "build_timeline",
             "description": "Chronological timeline of one account: its logins, Fail2ban bans on the IPs it used "
                            "or that tried its login, its sensitive changes and its alerts, merged oldest first. "
                            "The best tool for 'what did this account do?'.",
             "parameters": _schema({"login": STR, "days": {"type": "integer", "description": "1 to 30, default 7"}},
                                   ["login"])},
            {"name": "check_login_baseline",
             "description": "Is a login unusual? Compares one login event (by id, or the account's latest) with "
                            "the account's allowed logins over the previous N days: usual hours (UTC), countries, "
                            "IPs and devices, and lists what deviates.",
             "parameters": _schema({"login": STR, "login_event_id": INT,
                                    "days": {"type": "integer", "description": "7 to 90, default 30"}})},
            {"name": "propose_block_ip",
             "description": "Propose banning an IP in the SOC Fail2ban jail. Does NOT execute: a SOC Manager must approve.",
             "parameters": _schema({"ip": STR, "rationale": RATIONALE}, ["ip", "rationale"])},
            {"name": "propose_alert_state",
             "description": "Propose acknowledging or closing alerts. Does NOT execute: a SOC Manager must approve.",
             "parameters": _schema({
                 "alert_ids": {"type": "array", "items": {"type": "integer"}},
                 "state": {"type": "string", "enum": ["acknowledged", "closed"]},
                 "rationale": RATIONALE}, ["alert_ids", "state", "rationale"])},
            {"name": "propose_revoke_remote_access",
             "description": "Propose revoking a user's temporary remote access. Does NOT execute: a SOC Manager must approve.",
             "parameters": _schema({"login": STR, "rationale": RATIONALE}, ["login", "rationale"])},
            {"name": "propose_sync_and_correlate",
             "description": "Propose importing new Fail2ban bans and running correlation now. Needs SOC Manager approval.",
             "parameters": _schema({"rationale": RATIONALE}, ["rationale"])},
        ]

    # ------------------------------------------------------------------
    # Dispatch
    # ------------------------------------------------------------------
    @api.model
    def _dispatch(self, name, args, conversation=None):
        """Run tool `name` with `args`. Never raises: failures come back as {"error": ...}."""
        handler = getattr(self, "_tool_" + str(name), None) if str(name) in self._tool_names() else None
        if not handler:
            return {"error": _("Unknown tool %s.", name)}
        args = args if isinstance(args, dict) else {}
        try:
            with self.env.cr.savepoint():
                if str(name).startswith("propose_"):
                    return handler(args, conversation)
                return handler(args)
        except (UserError, AccessError) as exc:
            return {"error": str(exc.args[0] if exc.args else exc)}
        except Exception as exc:  # noqa: BLE001 - the model gets the error, the log gets the traceback
            _logger.exception("SOC Agent tool %s failed", name)
            return {"error": _("Tool failed: %s", exc)}

    @api.model
    def _tool_names(self):
        return {d["name"] for d in self._declarations()}

    # ------------------------------------------------------------------
    # Serializers
    # ------------------------------------------------------------------
    def _alert_dict(self, alert):
        return {"id": alert.id, "name": _t(alert.name), "rule": alert.rule, "severity": alert.severity,
                "state": alert.state, "when": _dt(alert.event_time), "user": _t(alert.user_id.login),
                "ip": alert.ip or ""}

    def _ban_dict(self, ban):
        return {"id": ban.id, "ip": ban.ip, "jail": ban.jail, "banned_at": _dt(ban.banned_at),
                "active": ban.is_active, "failures": ban.failure_count, "ban_count": ban.ban_count,
                "targeted_logins": _t(ban.targeted_logins), "matched_lines": _t(ban.matched_lines)}

    def _login_dict(self, event):
        return {"id": event.id, "when": _dt(event.event_time), "login": _t(event.login, 100), "ip": event.ip or "",
                "country": _t(event.country, 60), "status": event.status, "reason": event.reason,
                "user_agent": _t(event.user_agent)}

    def _log_dict(self, log):
        return {"id": log.id, "when": _dt(log.create_date), "user": _t(log.user_id.login, 100),
                "model": log.model_model or log.sudo().model_id.model or "", "method": log.method,
                "record": _t(log.name, 100), "res_id": log.res_id}

    def _sensitive_domain(self):
        return self.env["soc.alert"]._sensitive_change_domain()

    def _since(self, args, default_hours=24):
        return fields.Datetime.now() - timedelta(hours=_int(args.get("since_hours"), default_hours, 1, 24 * 90))

    # ------------------------------------------------------------------
    # Read tools
    # ------------------------------------------------------------------
    def _tool_get_dashboard_summary(self, args):
        days = _int(args.get("period_days"), 1, 1, 90)
        start = fields.Datetime.now() - timedelta(days=days)
        Ban, Login, Alert, Log = (self.env[m] for m in ("fail2ban.ban", "soc.login.event", "soc.alert", "auditlog.log"))
        ban_domain = [("banned_at", ">=", start)]
        log_domain = [("create_date", ">=", start)] + self._sensitive_domain()
        per_ip = Ban._read_group(ban_domain, ["ip"], ["__count"], order="__count desc")
        accounts = Counter()
        for ban in Ban.search(ban_domain + [("targeted_logins", "!=", False)], limit=1000):
            for login in (ban.targeted_logins or "").splitlines():
                accounts[_t(login, 100)] += 1
        return {
            "period_days": days,
            "open_alerts": Alert.search_count([("state", "!=", "closed")]),
            "active_bans": Ban.search_count([("is_active", "=", True)]),
            "bans": Ban.search_count(ban_domain),
            "attacker_ips": len(per_ip),
            "logins": Login.search_count([("event_time", ">=", start)]),
            "blocked_logins": Login.search_count([("event_time", ">=", start), ("status", "=", "blocked")]),
            "sensitive_changes": Log.search_count(log_domain),
            "deletions": Log.search_count(log_domain + [("method", "=", "unlink")]),
            "top_attacker_ips": [{"ip": ip, "bans": count} for ip, count in per_ip[:10]],
            "top_targeted_accounts": [{"login": login, "bans": c} for login, c in accounts.most_common(10)],
        }

    def _tool_search_alerts(self, args):
        domain = []
        state = args.get("state")
        if state == "open":
            domain.append(("state", "!=", "closed"))
        elif state:
            domain.append(("state", "=", state))
        if args.get("severity"):
            domain.append(("severity", "=", args["severity"]))
        if args.get("rule"):
            domain.append(("rule", "=", args["rule"]))
        alerts = self.env["soc.alert"].search(domain, limit=_int(args.get("limit"), 20, 1, MAX_ROWS))
        return {"alerts": [self._alert_dict(a) for a in alerts]}

    def _tool_get_alert(self, args):
        try:
            alert_id = int(args.get("alert_id"))
        except (TypeError, ValueError):
            return {"error": _("alert_id must be a number.")}
        alert = self.env["soc.alert"].browse(alert_id).exists()
        if not alert:
            return {"error": _("Alert %s does not exist.", alert_id)}
        data = self._alert_dict(alert)
        data.update(
            description=_t(alert.description, 1500),
            logins=[self._login_dict(e) for e in alert.login_event_ids[:MAX_ROWS]],
            bans=[self._ban_dict(b) for b in alert.ban_ids[:MAX_ROWS]],
            audit_logs=[self._log_dict(log) for log in alert.audit_log_ids[:MAX_ROWS]],
        )
        return data

    def _tool_investigate_ip(self, args):
        ip = self.env["fail2ban.bridge"].normalize_ip(str(args.get("ip") or ""))
        bans = self.env["fail2ban.ban"].search([("ip", "=", ip)], order="banned_at desc", limit=MAX_ROWS)
        logins = self.env["soc.login.event"].search([("ip", "=", ip)], order="event_time desc", limit=MAX_ROWS)
        alerts = self.env["soc.alert"].search([("ip", "=", ip)], limit=MAX_ROWS)
        return {
            "ip": ip,
            "country": self.env["soc.login.event"]._soc_resolve_country(ip),
            "currently_banned": any(bans.mapped("is_active")),
            "jails": sorted(set(bans.mapped("jail"))),
            "bans": [self._ban_dict(b) for b in bans],
            "logins": [self._login_dict(e) for e in logins],
            "alerts": [self._alert_dict(a) for a in alerts],
        }

    def _tool_investigate_user(self, args):
        login = str(args.get("login") or "").strip()
        if not login:
            return {"error": _("login is required.")}
        Login = self.env["soc.login.event"]
        events = Login.search([("login", "=", login)], order="event_time desc", limit=MAX_ROWS)
        user = self.env["res.users"].sudo().with_context(active_test=False).search([("login", "=", login)], limit=1)
        data = {
            "login": login,
            "known_user": bool(user),
            "logins": [self._login_dict(e) for e in events],
            "distinct_ips": sorted(set(events.mapped("ip")) - {False}),
            "countries": sorted(set(events.mapped("country")) - {False}),
        }
        if user:
            latest = events[:1]
            data.update(
                active=user.active,
                remote_access_status=user.soc_remote_access_status,
                allowed_remote_ip=user.soc_allowed_remote_ip or "",
                remote_access_until=_dt(user.soc_remote_access_until),
                two_factor=latest.user_2fa_status if latest else "",
                sensitive_changes=[self._log_dict(log) for log in self.env["auditlog.log"].search(
                    [("user_id", "=", user.id), ("create_date", ">=", fields.Datetime.now() - timedelta(days=7))]
                    + self._sensitive_domain(),
                    order="create_date desc", limit=MAX_ROWS)],
                alerts=[self._alert_dict(a) for a in self.env["soc.alert"].search([("user_id", "=", user.id)], limit=20)],
            )
        return data

    def _tool_search_login_events(self, args):
        domain = [("event_time", ">=", self._since(args))]
        for key in ("login", "ip", "status"):
            if args.get(key):
                domain.append((key, "=", str(args[key]).strip()))
        events = self.env["soc.login.event"].search(domain, order="event_time desc",
                                                    limit=_int(args.get("limit"), 30, 1, MAX_ROWS))
        return {"logins": [self._login_dict(e) for e in events]}

    def _tool_search_audit_logs(self, args):
        domain = [("create_date", ">=", self._since(args))]
        if args.get("login"):
            domain.append(("user_id.login", "=", str(args["login"]).strip()))
        if args.get("model"):
            model = self.env["ir.model"].sudo().search([("model", "=", str(args["model"]).strip())], limit=1)
            domain.append(("model_id", "=", model.id))
        if args.get("method"):
            domain.append(("method", "=", args["method"]))
        logs = self.env["auditlog.log"].search(domain, order="create_date desc",
                                               limit=_int(args.get("limit"), 30, 1, MAX_ROWS))
        return {"audit_logs": [self._log_dict(log) for log in logs]}

    def _tool_list_active_bans(self, args):
        bans = self.env["fail2ban.ban"].search([("is_active", "=", True)], order="banned_at desc",
                                               limit=_int(args.get("limit"), 50, 1, MAX_ROWS))
        return {"active_bans": [self._ban_dict(b) for b in bans]}

    def _tool_build_timeline(self, args):
        login = str(args.get("login") or "").strip()
        if not login:
            return {"error": _("login is required.")}
        days = _int(args.get("days"), 7, 1, 30)
        start = fields.Datetime.now() - timedelta(days=days)
        Ban, Alert = self.env["fail2ban.ban"], self.env["soc.alert"]
        events = self.env["soc.login.event"].search(
            [("login", "=", login), ("event_time", ">=", start)], order="event_time desc", limit=TIMELINE_ROWS)
        ips = sorted(set(events.mapped("ip")) - {False})
        bans = Ban.search([("banned_at", ">=", start), ("ip", "in", ips)], limit=TIMELINE_ROWS) if ips else Ban
        # Bans whose log lines tried this login (exact match: "admin" must not match "administrator").
        bans |= Ban.search([("banned_at", ">=", start), ("targeted_logins", "ilike", login)],
                           limit=TIMELINE_ROWS).filtered(lambda b: login in (b.targeted_logins or "").splitlines())
        user = self.env["res.users"].sudo().with_context(active_test=False).search([("login", "=", login)], limit=1)
        logs = self.env["auditlog.log"]
        alert_domain = [("ip", "in", ips)] if ips else []
        if user:
            logs = logs.search([("user_id", "=", user.id), ("create_date", ">=", start)] + self._sensitive_domain(),
                               order="create_date desc", limit=TIMELINE_ROWS)
            alert_domain = ["|", ("user_id", "=", user.id)] + alert_domain if alert_domain else [("user_id", "=", user.id)]
        alerts = Alert.search([("event_time", ">=", start)] + alert_domain, limit=TIMELINE_ROWS) if alert_domain else Alert

        entries = (
            [(e.event_time, dict(type="login", **self._login_dict(e))) for e in events]
            + [(b.banned_at, dict(type="ban", **self._ban_dict(b))) for b in bans]
            + [(log.create_date, dict(type="change", **self._log_dict(log))) for log in logs]
            + [(a.event_time, dict(type="alert", **self._alert_dict(a))) for a in alerts]
        )
        entries.sort(key=lambda item: item[0] or fields.Datetime.now())
        truncated = len(entries) > TIMELINE_ROWS
        return {
            "login": login,
            "known_user": bool(user),
            "period_days": days,
            "counts": dict(Counter(entry["type"] for _when, entry in entries)),
            "truncated": truncated,
            "timeline": [entry for _when, entry in entries[-TIMELINE_ROWS:]],
        }

    def _tool_check_login_baseline(self, args):
        Login = self.env["soc.login.event"]
        if args.get("login_event_id"):
            try:
                target = Login.browse(int(args["login_event_id"])).exists()
            except (TypeError, ValueError):
                return {"error": _("login_event_id must be a number.")}
            if not target:
                return {"error": _("Login event %s does not exist.", args["login_event_id"])}
        else:
            login = str(args.get("login") or "").strip()
            if not login:
                return {"error": _("Give login or login_event_id.")}
            target = Login.search([("login", "=", login)], order="event_time desc", limit=1)
            if not target:
                return {"error": _("No login events for %s.", _t(login, 100))}
        days = _int(args.get("days"), 30, 7, 90)
        baseline = Login.search([
            ("login", "=", target.login), ("status", "=", "allowed"), ("id", "!=", target.id),
            ("event_time", "<", target.event_time), ("event_time", ">=", target.event_time - timedelta(days=days)),
        ], order="event_time desc", limit=BASELINE_ROWS)
        result = {"event": self._login_dict(target), "period_days": days, "baseline_logins": len(baseline)}
        if not baseline:
            result.update(unusual=None, deviations=[], note=_(
                "No allowed logins for this account in the period before this event: no baseline to compare with."))
            return result

        hours = Counter(e.event_time.hour for e in baseline)
        countries = Counter(e.country or "Unknown" for e in baseline)
        ips = Counter(e.ip or "" for e in baseline)
        devices = Counter(_t(e.client_summary, 100) for e in baseline)
        hour = target.event_time.hour
        # Share of baseline logins within an hour either side of this one (wrapping past midnight).
        near = sum(hours[(hour + d) % 24] for d in (-1, 0, 1)) / len(baseline)
        deviations = []
        if (target.ip or "") not in ips:
            deviations.append(_("new IP address %s", target.ip or "?"))
        if (target.country or "Unknown") not in countries:
            deviations.append(_("new country %s", _t(target.country, 60)))
        if near < 0.1:
            deviations.append(_("unusual hour: %(hour)02d:00 UTC (%(pct)d%% of usual logins are within an hour of it)",
                                hour=hour, pct=round(near * 100)))
        device = _t(target.client_summary, 100)
        if device not in devices:
            deviations.append(_("new device/client %s", device))
        if target.client_is_automated:
            deviations.append(_("automated or script client"))

        def top(counter, key, n=10):
            return [{key: value, "logins": count} for value, count in counter.most_common(n)]

        result.update(
            unusual=bool(deviations),
            deviations=deviations,
            usual_hours_utc=[{"hour": h, "logins": c} for h, c in sorted(hours.items())],
            countries=top(countries, "country"),
            ips=top(ips, "ip"),
            devices=top(devices, "device"),
            first_seen=_dt(baseline[-1].event_time),
            last_seen=_dt(baseline[0].event_time),
        )
        return result

    # ------------------------------------------------------------------
    # Propose tools (create pending proposals only)
    # ------------------------------------------------------------------
    def _propose(self, action_type, params, args, conversation):
        proposal = self.env["soc.agent.proposal"]._create_proposal(action_type, params, args.get("rationale"))
        if conversation is not None and "conversation_id" in proposal._fields:
            proposal.sudo().conversation_id = conversation.id
        return {"proposal_id": proposal.id, "summary": proposal.summary, "status": "pending_approval",
                "note": "Shown to the user with Approve/Reject buttons. Nothing has been executed."}

    def _tool_propose_block_ip(self, args, conversation):
        return self._propose("block_ip", {"ip": args.get("ip")}, args, conversation)

    def _tool_propose_alert_state(self, args, conversation):
        return self._propose("alert_state", {"alert_ids": args.get("alert_ids"), "state": args.get("state")},
                             args, conversation)

    def _tool_propose_revoke_remote_access(self, args, conversation):
        return self._propose("revoke_remote_access", {"login": args.get("login")}, args, conversation)

    def _tool_propose_sync_and_correlate(self, args, conversation):
        return self._propose("sync_and_correlate", {}, args, conversation)
