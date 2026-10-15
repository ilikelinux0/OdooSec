{
    "name": "Fail2ban Logger",
    "version": "17.0.1.0.0",
    "summary": "Import Fail2ban bans into Odoo and manage jails through a root-owned helper",
    "description": """
Reads the Fail2ban SQLite database (read-only) on a schedule and stores every
ban as an Odoo record, so history survives Fail2ban's own purge. Jail settings,
bans and unbans go through /usr/local/bin/odoo-f2b-helper via sudo; Odoo never
writes files into /etc/fail2ban itself.
""",
    "category": "Administration/Security",
    "license": "LGPL-3",
    "depends": ["base"],
    "data": [
        "security/fail2ban_security.xml",
        "security/ir.model.access.csv",
        "data/ir_cron.xml",
        "views/fail2ban_ban_views.xml",
        "wizard/fail2ban_config_wizard_views.xml",
        "views/fail2ban_menus.xml",
    ],
    "installable": True,
    "application": True,
}
