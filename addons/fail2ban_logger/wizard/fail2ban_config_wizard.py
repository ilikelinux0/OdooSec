import ipaddress
import re

from odoo import _, api, fields, models
from odoo.exceptions import AccessError, ValidationError

MANAGER_GROUP = "fail2ban_logger.group_fail2ban_manager"
MAX_IGNORE_ENTRIES = 50
CONFIG_PREFIX = "fail2ban_logger.config."
# Normalised (ip_network(..., strict=False)) forms of the helper's fixed "127.0.0.1/8 ::1".
ALWAYS_IGNORED = {"127.0.0.0/8", "::1/128"}


class Fail2banConfigWizard(models.TransientModel):
    """Collects answers and passes them to the helper as plain arguments.

    The wizard never produces the file that root installs. The helper renders
    the config from its own template, so "Preview" shows exactly what "Apply"
    writes: one source of truth, owned by root.
    """

    _name = "fail2ban.config.wizard"
    _description = "Configure Fail2ban"

    protect_odoo = fields.Boolean("Protect the Odoo login", default=True)
    protect_ssh = fields.Boolean("Protect SSH", default=True)
    max_retry = fields.Integer("Failed attempts before a ban", default=5)
    find_time_minutes = fields.Integer("Counting window (minutes)", default=10)
    ban_time_minutes = fields.Integer("Ban length (minutes)", default=60)
    incremental_bans = fields.Boolean(
        "Ban repeat offenders for longer", default=True,
        help="Fail2ban's bantime.increment: each new ban of the same address lasts longer.",
    )
    ignore_ips = fields.Char(
        "Never ban", default="",
        help="Additional addresses or networks, separated by commas or spaces "
             "(loopback 127.0.0.1/8 and ::1 are always ignored). Add your office and VPN ranges.",
    )
    output = fields.Text("Result", readonly=True)

    @api.model
    def default_get(self, fields_list):
        res = super().default_get(fields_list)
        icp = self.env["ir.config_parameter"].sudo()
        bool_fields = ("protect_odoo", "protect_ssh", "incremental_bans")
        int_fields = ("max_retry", "find_time_minutes", "ban_time_minutes")
        for fname in bool_fields:
            if fname in fields_list:
                raw = icp.get_param(CONFIG_PREFIX + fname)
                if raw not in (False, None, ""):
                    res[fname] = str(raw).strip().lower() in ("1", "true", "yes", "on")
        for fname in int_fields:
            if fname in fields_list:
                raw = icp.get_param(CONFIG_PREFIX + fname)
                if raw not in (False, None, ""):
                    try:
                        res[fname] = int(raw)
                    except (TypeError, ValueError):
                        pass
        if "ignore_ips" in fields_list:
            raw = icp.get_param(CONFIG_PREFIX + "ignore_ips")
            if raw not in (False, None):
                res["ignore_ips"] = raw
        return res

    def _save_applied_config(self):
        self.ensure_one()
        icp = self.env["ir.config_parameter"].sudo()
        icp.set_param(CONFIG_PREFIX + "protect_odoo", "True" if self.protect_odoo else "False")
        icp.set_param(CONFIG_PREFIX + "protect_ssh", "True" if self.protect_ssh else "False")
        icp.set_param(CONFIG_PREFIX + "max_retry", str(int(self.max_retry)))
        icp.set_param(CONFIG_PREFIX + "find_time_minutes", str(int(self.find_time_minutes)))
        icp.set_param(CONFIG_PREFIX + "ban_time_minutes", str(int(self.ban_time_minutes)))
        icp.set_param(CONFIG_PREFIX + "incremental_bans", "True" if self.incremental_bans else "False")
        icp.set_param(CONFIG_PREFIX + "ignore_ips", (self.ignore_ips or "").strip())

    @api.constrains("max_retry", "find_time_minutes", "ban_time_minutes", "ignore_ips")
    def _check_values(self):
        for wiz in self:
            if not 1 <= wiz.max_retry <= 100:
                raise ValidationError(_("Failed attempts must be between 1 and 100."))
            if not 1 <= wiz.find_time_minutes <= 1440:
                raise ValidationError(_("The counting window must be between 1 minute and 24 hours."))
            if not 1 <= wiz.ban_time_minutes <= 525600:
                raise ValidationError(_("The ban length must be between 1 minute and 1 year."))
            wiz._ignore_networks()

    def _ignore_networks(self):
        self.ensure_one()
        tokens = [t for t in re.split(r"[\s,]+", self.ignore_ips or "") if t]
        if len(tokens) > MAX_IGNORE_ENTRIES:
            raise ValidationError(_("Use at most %s entries in Never ban.", MAX_IGNORE_ENTRIES))
        networks = []
        seen = set()
        for token in tokens:
            try:
                normalized = str(ipaddress.ip_network(token, strict=False))
            except ValueError:
                raise ValidationError(_("%s is not an IP address or network.", token)) from None
            if normalized in ALWAYS_IGNORED or normalized in seen:
                continue
            seen.add(normalized)
            networks.append(normalized)
        return networks

    def _helper_args(self):
        self.ensure_one()
        self._check_values()
        flag = lambda value: "1" if value else "0"  # noqa: E731
        return [
            "--odoo", flag(self.protect_odoo),
            "--ssh", flag(self.protect_ssh),
            "--maxretry", str(self.max_retry),
            "--findtime", str(self.find_time_minutes * 60),
            "--bantime", str(self.ban_time_minutes * 60),
            "--increment", flag(self.incremental_bans),
            "--ignoreip", ",".join(self._ignore_networks()),
        ]

    def _check_manager(self):
        if not self.env.user.has_group(MANAGER_GROUP):
            raise AccessError(_("Only Fail2ban managers can change the Fail2ban configuration."))

    def _reopen(self):
        return {
            "type": "ir.actions.act_window",
            "res_model": self._name,
            "res_id": self.id,
            "view_mode": "form",
            "target": "new",
            "name": _("Configure Fail2ban"),
        }

    def action_preview(self):
        self._check_manager()
        self.output = self.env["fail2ban.bridge"].run_helper("render", *self._helper_args())
        return self._reopen()

    def action_apply(self):
        self._check_manager()
        self.output = self.env["fail2ban.bridge"].run_helper("apply", *self._helper_args())
        self._save_applied_config()
        return self._reopen()

    def action_check_status(self):
        self._check_manager()
        self.output = self.env["fail2ban.bridge"].run_helper("status")
        return self._reopen()
