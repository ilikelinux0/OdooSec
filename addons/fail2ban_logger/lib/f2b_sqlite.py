"""Read-only access to the Fail2ban SQLite database.

No Odoo imports on purpose: this file can be unit tested, or reused by a
standalone export script, without an Odoo registry.

Schema notes (Fail2ban 0.11 / 1.x):
  bans(jail, ip, timeofban, bantime, bancount, data)  - ban history, purged
                                                         after `dbpurgeage`
  bips(ip, jail, timeofban, bantime, bancount, data)  - bans currently in force
Fail2ban 0.9/0.10 have no `bips` table and no bantime/bancount columns; the
reader degrades gracefully.
"""
import json
import os
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timezone
from urllib.parse import quote

MAX_MATCH_LINES = 20
MAX_MATCH_CHARS = 4000
_KNOWN_TABLES = ("bans", "bips", "jails")


class Fail2banDbError(Exception):
    """The Fail2ban database could not be read."""


def ts_to_datetime(ts):
    """Epoch seconds -> naive UTC datetime, which is what Odoo stores."""
    return datetime.fromtimestamp(int(ts), tz=timezone.utc).replace(tzinfo=None)


def connect_readonly(path, timeout=5.0):
    if not os.path.exists(path):
        raise Fail2banDbError(
            f"Fail2ban database not found at {path} (or its directory is not "
            f"accessible to the Odoo user). Check 'dbfile' in fail2ban.conf and "
            f"'fail2ban_db_path' in odoo.conf."
        )
    if not os.access(path, os.R_OK):
        raise Fail2banDbError(
            f"The Odoo system user cannot read {path}. Grant read access with an "
            f"ACL (README, step 3)."
        )
    try:
        # mode=ro: we can never write to Fail2ban's state, even by accident.
        conn = sqlite3.connect(f"file:{quote(path)}?mode=ro", uri=True, timeout=timeout)
    except sqlite3.Error as err:
        raise Fail2banDbError(f"Cannot open {path}: {err}") from err
    conn.row_factory = sqlite3.Row
    return conn


def run_query(path, func, *args, timeout=5.0, **kwargs):
    """Open the DB, run func(conn, ...), always close, normalize errors."""
    try:
        with closing(connect_readonly(path, timeout)) as conn:
            return func(conn, *args, **kwargs)
    except sqlite3.Error as err:
        raise Fail2banDbError(f"SQLite error while reading {path}: {err}") from err


def table_columns(conn, table):
    if table not in _KNOWN_TABLES:  # table names can't be bound as parameters
        raise ValueError(table)
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def _int_or_none(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _decode_data(raw):
    if raw is None:
        return {}
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _matches_text(data):
    """Fail2ban stores matched lines either as strings or as lists of fragments."""
    lines = []
    for match in data.get("matches") or []:
        if isinstance(match, (list, tuple)):
            match = "".join(str(part) for part in match)
        lines.append(str(match).rstrip("\r\n"))
    return "\n".join(lines[-MAX_MATCH_LINES:])[-MAX_MATCH_CHARS:]


def read_bans(conn, since_ts=0, limit=5000):
    """Ban history rows with timeofban >= since_ts, oldest first."""
    cols = table_columns(conn, "bans")
    if not {"jail", "ip", "timeofban"} <= cols:
        raise Fail2banDbError(
            "Table 'bans' is missing or has an unknown layout - is this a Fail2ban database?"
        )
    select = ", ".join([
        "jail",
        "ip",
        "timeofban",
        "bantime" if "bantime" in cols else "NULL AS bantime",
        "bancount" if "bancount" in cols else "1 AS bancount",
        "data" if "data" in cols else "NULL AS data",
    ])
    rows = conn.execute(
        f"SELECT {select} FROM bans WHERE timeofban >= ? ORDER BY timeofban ASC LIMIT ?",
        (int(since_ts), int(limit)),
    ).fetchall()
    result = []
    for row in rows:
        if not row["ip"] or not row["jail"]:
            continue
        data = _decode_data(row["data"])
        result.append({
            "jail": str(row["jail"]),
            "ip": str(row["ip"]),
            "timeofban": int(row["timeofban"]),
            "bantime": _int_or_none(row["bantime"]),
            "bancount": _int_or_none(row["bancount"]) or 1,
            "failures": _int_or_none(data.get("failures")) or 0,
            "matches": _matches_text(data),
        })
    return result


def read_active(conn, now_ts=None):
    """Set of (jail, ip) currently banned, or None if this Fail2ban has no bips table."""
    if not table_columns(conn, "bips"):
        return None
    now_ts = int(time.time()) if now_ts is None else int(now_ts)
    active = set()
    for row in conn.execute("SELECT jail, ip, timeofban, bantime FROM bips"):
        bantime = _int_or_none(row["bantime"])
        if bantime is None or bantime < 0 or int(row["timeofban"]) + bantime > now_ts:
            active.add((str(row["jail"]), str(row["ip"])))
    return active
