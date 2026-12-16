{
    "name": "Security Operations Dashboard",
    "version": "17.0.1.2.0",
    "summary": "Correlate Fail2ban bans, logins and audit logs on one screen",
    "description": """
Presentation and analytics layer. Puts external threats (Fail2ban bans) next to
internal activity (OCA auditlog) and successful logins, and raises alerts when
they line up: a banned address logging in, a brute-forced account logging in
from a new address, or a burst of deletions on sensitive models.
""",
    "category": "Administration/Security",
    "license": "LGPL-3",
    "depends": ["fail2ban_logger", "auditlog", "mail"],
    "data": [
        "security/soc_security.xml",
        "security/ir.model.access.csv",
        "data/soc_config_data.xml",
        "data/ir_cron.xml",
        "views/fail2ban_ban_views.xml",
        "views/soc_login_event_views.xml",
        "views/soc_work_session_views.xml",
        "views/soc_alert_views.xml",
        "views/soc_dashboard_views.xml",
        "views/res_users_remote_views.xml",
        "views/res_config_settings_views.xml",
        "views/soc_agent_proposal_views.xml",
        "views/soc_menus.xml",
    ],
    "assets": {
        "web.assets_backend": [
            "security_soc_dashboard/static/src/scss/soc_dashboard.scss",
            "security_soc_dashboard/static/src/js/soc_dashboard_auto_refresh.js",
            "security_soc_dashboard/static/src/js/remote_access_list.js",
            "security_soc_dashboard/static/src/js/login_event_investigate_list.js",
            "security_soc_dashboard/static/src/scss/soc_agent_chat.scss",
            "security_soc_dashboard/static/src/xml/soc_agent_chat.xml",
            "security_soc_dashboard/static/src/js/soc_agent_markdown.js",
            "security_soc_dashboard/static/src/js/soc_agent_chat.js",
            "security_soc_dashboard/static/src/js/soc_dashboard_form.js",
            "security_soc_dashboard/static/src/js/soc_readonly_form.js",
        ],
    },
    "post_init_hook": "_set_default_params",
    "installable": True,
    "application": False,
}
