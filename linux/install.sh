#!/bin/bash
#
# install.sh - set up Fail2ban for the fail2ban_logger Odoo module in one step.
#
# Run on the Odoo server (Odoo installed natively, not in Docker), from this folder:
#
#   sudo ./install.sh                                   # defaults
#   sudo ./install.sh -- --ignoreip 192.168.56.0/24     # extra options for the jail config
#
# What it does (safe to run again; every step checks before it changes anything):
#   1. installs fail2ban and acl if they are missing (apt), and starts fail2ban
#   2. finds Odoo's log file in odoo.conf and writes it into the helper
#   3. installs /usr/local/bin/odoo-f2b-helper (root-owned, 0755)
#   4. checks and installs /etc/sudoers.d/odoo-f2b-helper (0440)
#   5. gives the Odoo user read-only access to the Fail2ban database (ACL)
#   6. writes the odoo-login jail and filter through the helper, then reloads fail2ban
#   7. checks everything as the Odoo user, the way Odoo will call it
#
# Options:
#   --odoo-user USER    system user Odoo runs as            (default: odoo)
#   --odoo-conf PATH    Odoo configuration file             (default: /etc/odoo/odoo.conf)
#   --odoo-log PATH     Odoo log file; overrides odoo.conf  (default: 'logfile' from odoo.conf)
#   --service NAME      Odoo systemd service                (default: odoo)
#   --no-apply          install and grant access, but leave the jail config alone
#   -- ...              everything after -- goes to 'odoo-f2b-helper apply'
#                       (--odoo --ssh --maxretry --findtime --bantime --increment --ignoreip)

set -euo pipefail
umask 022
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

readonly HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
readonly HELPER_SRC=$HERE/odoo-f2b-helper
readonly SUDOERS_SRC=$HERE/odoo-f2b-helper.sudoers
readonly HELPER_DST=/usr/local/bin/odoo-f2b-helper
readonly SUDOERS_DST=/etc/sudoers.d/odoo-f2b-helper
readonly F2B_CLIENT=/usr/bin/fail2ban-client
readonly DEFAULT_DB=/var/lib/fail2ban/fail2ban.sqlite3

ODOO_USER=odoo
ODOO_CONF=/etc/odoo/odoo.conf
ODOO_LOG=""
SERVICE=odoo
APPLY=1
APPLY_ARGS=()
WARNINGS=()

step() { printf '\n==> %s\n' "$*"; }
ok()   { printf '    ok: %s\n' "$*"; }
warn() { printf '    WARNING: %s\n' "$*" >&2; WARNINGS+=("$*"); }
die()  { printf '\ninstall.sh: %s\n' "$*" >&2; exit 1; }

usage() { sed -n '2,/^$/{s/^# \{0,1\}//;p}' "${BASH_SOURCE[0]}"; exit "${1:-0}"; }

# Paths end up in a root-owned script and in a sed expression: keep them plain.
is_plain_path() { [[ $1 =~ ^/[A-Za-z0-9._/-]+$ && $1 != *..* ]]; }

# ---- arguments ----------------------------------------------------------------
while (( $# )); do
    case $1 in
        --odoo-user) (( $# >= 2 )) || die "$1 needs a value"; ODOO_USER=$2; shift 2 ;;
        --odoo-conf) (( $# >= 2 )) || die "$1 needs a value"; ODOO_CONF=$2; shift 2 ;;
        --odoo-log)  (( $# >= 2 )) || die "$1 needs a value"; ODOO_LOG=$2;  shift 2 ;;
        --service)   (( $# >= 2 )) || die "$1 needs a value"; SERVICE=$2;   shift 2 ;;
        --no-apply)  APPLY=0; shift ;;
        -h|--help)   usage 0 ;;
        --)          shift; APPLY_ARGS=("$@"); break ;;
        *)           printf 'Unknown option: %s\n\n' "$1" >&2; usage 1 ;;
    esac
done

(( EUID == 0 )) || die "run me as root: sudo $0 $*"
[[ -f $HELPER_SRC && -f $SUDOERS_SRC ]] || die "odoo-f2b-helper and odoo-f2b-helper.sudoers must be next to install.sh ($HERE)"
[[ $ODOO_USER =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || die "'$ODOO_USER' is not a valid user name"
id -u "$ODOO_USER" >/dev/null 2>&1 \
    || die "system user '$ODOO_USER' does not exist. Odoo must be installed natively on this machine (not in Docker); use --odoo-user if it runs as another user."

# Files copied from Windows can arrive with CRLF endings, which breaks bash and sudoers.
for f in "$HELPER_SRC" "$SUDOERS_SRC"; do
    ! grep -q $'\r' "$f" || die "$f has Windows (CRLF) line endings. Fix with: sed -i 's/\\r\$//' $f"
done

# ---- 1. packages and service -----------------------------------------------------
step "1/7 Fail2ban, sudo and acl packages"
missing=()
[[ -x $F2B_CLIENT ]]             || missing+=(fail2ban)
command -v setfacl >/dev/null    || missing+=(acl)
command -v sudo >/dev/null       || missing+=(sudo)
if (( ${#missing[@]} )); then
    command -v apt-get >/dev/null || die "please install: ${missing[*]}"
    echo "    installing: ${missing[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${missing[@]}" >/dev/null
fi
ok "packages present"

if ! "$F2B_CLIENT" ping >/dev/null 2>&1; then
    if [[ -d /run/systemd/system ]]; then
        systemctl enable --now fail2ban >/dev/null 2>&1 || true
    else
        "$F2B_CLIENT" -x start >/dev/null 2>&1 || true   # no systemd (container)
    fi
    for _ in $(seq 1 20); do
        "$F2B_CLIENT" ping >/dev/null 2>&1 && break
        sleep 0.5
    done
fi
"$F2B_CLIENT" ping >/dev/null 2>&1 \
    || die "fail2ban does not start. See: journalctl -u fail2ban -n 30  (or /var/log/fail2ban.log)"
ok "fail2ban is running"

# ---- 2. Odoo log file ------------------------------------------------------------
step "2/7 Odoo log file"
if [[ -z $ODOO_LOG ]]; then
    [[ -f $ODOO_CONF ]] || die "$ODOO_CONF not found. Pass --odoo-conf PATH, or --odoo-log PATH directly."
    ODOO_LOG=$(sed -n 's/^[[:space:]]*logfile[[:space:]]*=[[:space:]]*//p' "$ODOO_CONF" | tail -n 1 | tr -d '\r' | sed 's/[[:space:]]*#.*$//; s/[[:space:]]*$//; s/^["'\'']//; s/["'\'']$//')
    if [[ -z $ODOO_LOG || ${ODOO_LOG,,} == false || ${ODOO_LOG,,} == none ]]; then
        die "$ODOO_CONF has no 'logfile' entry, so Odoo logs only to the journal and Fail2ban has nothing to read.
Add this line under [options] in $ODOO_CONF, restart Odoo, and run me again:
    logfile = /var/log/odoo/odoo-server.log"
    fi
fi
is_plain_path "$ODOO_LOG" || die "unusual log path '$ODOO_LOG' (only letters, digits, . _ - / allowed)"
if [[ ! -f $ODOO_LOG ]]; then
    log_dir=$(dirname "$ODOO_LOG")
    odoo_group=$(id -gn "$ODOO_USER")
    if [[ ! -d $log_dir ]]; then
        install -d -o "$ODOO_USER" -g "$odoo_group" -m 0750 "$log_dir"
    fi
    install -o "$ODOO_USER" -g "$odoo_group" -m 0640 /dev/null "$ODOO_LOG"
    warn "$ODOO_LOG did not exist; created it empty. Restart Odoo so it starts writing there."
fi
ok "$ODOO_LOG"

# ---- 3. helper -----------------------------------------------------------------
step "3/7 Helper $HELPER_DST"
grep -q '^readonly ODOO_LOG=' "$HELPER_SRC" || die "unexpected helper layout: no 'readonly ODOO_LOG=' line"
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
sed "s|^readonly ODOO_LOG=[^ ]*|readonly ODOO_LOG=$ODOO_LOG|" "$HELPER_SRC" > "$tmp"
bash -n "$tmp" || die "the helper has a syntax error after setting the log path"
install -o root -g root -m 0755 "$tmp" "$HELPER_DST"
ok "installed, ODOO_LOG=$ODOO_LOG"

# ---- 4. sudoers ----------------------------------------------------------------
step "4/7 sudo rule $SUDOERS_DST"
sed "s|^odoo ALL=|$ODOO_USER ALL=|" "$SUDOERS_SRC" > "$tmp"
visudo -cqf "$tmp" || die "the sudoers file did not pass 'visudo -c'; nothing was installed"
install -o root -g root -m 0440 "$tmp" "$SUDOERS_DST"
visudo -cq || die "sudo configuration is invalid after installing $SUDOERS_DST - remove it and check"
ok "$ODOO_USER may run $HELPER_DST as root, nothing else"

# sudo does not work from a service started with NoNewPrivileges=yes.
if [[ -d /run/systemd/system ]] && systemctl cat "$SERVICE" >/dev/null 2>&1; then
    if [[ $(systemctl show -p NoNewPrivileges --value "$SERVICE") == yes ]]; then
        warn "service '$SERVICE' runs with NoNewPrivileges=yes, so sudo (ban, unban, configure) will fail from Odoo. Remove it from the unit and restart Odoo."
    fi
fi

# ---- 5. read access to the Fail2ban database ------------------------------------
step "5/7 Read access to the Fail2ban database"
db=$("$F2B_CLIENT" get dbfile 2>/dev/null | sed -n 's/^`- //p' | tail -n 1)
[[ -n $db ]] || db=$DEFAULT_DB
[[ $db != :memory: && $db != None ]] || die "Fail2ban keeps no database (dbfile = $db). Set dbfile in /etc/fail2ban/fail2ban.local."
for _ in $(seq 1 10); do [[ -f $db ]] && break; sleep 0.5; done
[[ -f $db ]] || die "Fail2ban database $db does not exist"
# Directory: traverse only (x). File: read only (r). Odoo opens it with mode=ro.
setfacl -m "u:$ODOO_USER:x" "$(dirname "$db")"
setfacl -m "u:$ODOO_USER:r" "$db"
setfacl -d -m "u:$ODOO_USER:r" "$(dirname "$db")" 2>/dev/null || true
sudo -u "$ODOO_USER" test -r "$db" || die "$ODOO_USER still cannot read $db (filesystem without ACL support?)"
ok "$ODOO_USER can read $db"
if [[ $db != "$DEFAULT_DB" ]]; then
    warn "the database is not at the default path. Add 'fail2ban_db_path = $db' under [options] in $ODOO_CONF and restart Odoo."
fi

# ---- 6. jail and filter ----------------------------------------------------------
step "6/7 odoo-login jail and filter"
if (( APPLY )); then
    "$HELPER_DST" apply "${APPLY_ARGS[@]}" | sed 's/^/    /'
else
    echo "    skipped (--no-apply). Configure later from Odoo: Security > Configure Fail2ban."
fi

# ---- 7. check as the Odoo user ----------------------------------------------------
step "7/7 Check: run the helper as $ODOO_USER, the way Odoo does"
if out=$(sudo -u "$ODOO_USER" sudo -n "$HELPER_DST" status 2>&1); then
    printf '%s\n' "$out" | { grep -v "jail 'recidive' does not exist" || true; } | sed 's/^/    /'
    ok "sudo rule works"
else
    printf '%s\n' "$out" | sed 's/^/    /'
    die "$ODOO_USER cannot run the helper through sudo"
fi

echo
if (( ${#WARNINGS[@]} )); then
    echo "Done, with ${#WARNINGS[@]} warning(s):"
    printf '  - %s\n' "${WARNINGS[@]}"
else
    echo "Done. Upgrade or install the fail2ban_logger module in Odoo, then try a few wrong passwords."
fi
echo "Test the filter any time with:"
echo "  sudo fail2ban-regex $ODOO_LOG /etc/fail2ban/filter.d/odoo-login.conf"
