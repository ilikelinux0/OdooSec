from . import controllers
from . import models

# Defaults for a fresh install. They are set from a hook instead of a noupdate XML file:
# an XML record clashes (duplicate key) with a parameter that already exists without an
# XML id, for example one saved from Security > Settings, and stops the module updating.
DEFAULT_PARAMS = {
    "security_soc_dashboard.sensitive_models": (
        "res.users,res.groups,res.partner,res.partner.bank,account.move,account.payment,"
        "hr.employee,ir.rule,ir.model.access,ir.config_parameter"
    ),
    "security_soc_dashboard.ban_lookback_days": "7",
    "security_soc_dashboard.new_ip_lookback_days": "30",
    "security_soc_dashboard.followup_minutes": "60",
    "security_soc_dashboard.mass_delete_threshold": "20",
    "security_soc_dashboard.mass_delete_window_minutes": "10",
    "security_soc_dashboard.block_jail": "odoo-login",
    # Without a network list, the enforced network restriction would lock every user out.
    "security_soc_dashboard.company_networks": "127.0.0.1,172.16.0.0/12",
    "security_soc_dashboard.enforce_company_network": "True",
    "security_soc_dashboard.notification_cooldown_minutes": "60",
}


def _set_default_params(env):
    """Set each default parameter that is missing; never overwrite an existing value."""
    ICP = env["ir.config_parameter"].sudo()
    for key, value in DEFAULT_PARAMS.items():
        if ICP.get_param(key) is False:
            ICP.set_param(key, value)
