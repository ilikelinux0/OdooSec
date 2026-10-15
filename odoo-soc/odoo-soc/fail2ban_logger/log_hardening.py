"""Keep attacker-supplied text from forging lines in Odoo's auth log.

Odoo logs failed logins as
    "Login failed for db:%s login:%s from %s"
and the login is whatever the client sent. If it contains a newline, the
client can write a complete fake "Login failed ... from <victim IP>" line,
and Fail2ban would ban the victim. This filter escapes control characters in
the arguments of every record emitted by the res.users logger, so each login
attempt stays on exactly one line.

Verify on your Odoo version whether this is needed (send a login containing
%0a and look at the log) - if it is, that's worth a line in your report.
"""
import logging
import re

AUTH_LOGGER = "odoo.addons.base.models.res_users"
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def _escape(value):
    if isinstance(value, str) and _CONTROL_CHARS.search(value):
        return _CONTROL_CHARS.sub(lambda m: "\\x%02x" % ord(m.group()), value)
    return value


class EscapeControlCharacters(logging.Filter):
    marker = "fail2ban_logger_escape_control_chars"

    def filter(self, record):
        if isinstance(record.args, tuple):
            record.args = tuple(_escape(arg) for arg in record.args)
        return True


def install():
    logger = logging.getLogger(AUTH_LOGGER)
    if not any(getattr(f, "marker", None) == EscapeControlCharacters.marker for f in logger.filters):
        logger.addFilter(EscapeControlCharacters())
