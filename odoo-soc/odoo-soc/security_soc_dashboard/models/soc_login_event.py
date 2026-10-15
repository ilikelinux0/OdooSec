from odoo import fields, models


class SocLoginEvent(models.Model):
    """One row per accepted password, with the client address.

    Odoo core keeps no login IPs before 18 (res.device.log); this is what lets
    us join Fail2ban's IPs to Odoo users.
    """

    _name = "soc.login.event"
    _description = "Login (password accepted)"
    _order = "event_time desc, id desc"
    _rec_name = "login"

    user_id = fields.Many2one("res.users", string="User", index=True, ondelete="set null", readonly=True)
    login = fields.Char(readonly=True)
    ip = fields.Char("IP address", index=True, readonly=True)
    user_agent = fields.Char(readonly=True)
    event_time = fields.Datetime("When", required=True, index=True, readonly=True, default=fields.Datetime.now)
    ip_ban_count = fields.Integer("Bans on this IP", compute="_compute_ip_ban_count")

    def _compute_ip_ban_count(self):
        Ban = self.env["fail2ban.ban"]
        counts = {}
        ips = [ip for ip in set(self.mapped("ip")) if ip]
        if ips:
            for ip, count in Ban._read_group([("ip", "in", ips)], ["ip"], ["__count"]):
                counts[ip] = count
        for event in self:
            event.ip_ban_count = counts.get(event.ip, 0)
