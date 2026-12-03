#!/bin/sh
# Install the Wazuh weekly report + cron schedule on a Linux host (Debian/Ubuntu/RHEL family).
# Safe to re-run: updates the script and cron file, never overwrites an existing config.
#
#   sudo ./install.sh              install / upgrade
#   sudo ./install.sh --uninstall  remove script, cron and logrotate entries (keeps config + reports)
set -eu

APP_DIR=/opt/wazuh-report
ETC_DIR=/etc/wazuh-report
DATA_DIR=/var/lib/wazuh-report
LOG_DIR=/var/log/wazuh-report
RUN_USER=wazuhreport
CRON_FILE=/etc/cron.d/wazuh-report
LOGROTATE_FILE=/etc/logrotate.d/wazuh-report
SRC_DIR=$(cd "$(dirname "$0")" && pwd)

die() { echo "ERROR: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root (sudo $0)"

if [ "${1:-}" = "--uninstall" ]; then
    rm -f "$CRON_FILE" "$LOGROTATE_FILE"
    rm -rf "$APP_DIR"
    echo "Removed $APP_DIR, $CRON_FILE, $LOGROTATE_FILE."
    echo "Kept $ETC_DIR, $DATA_DIR, $LOG_DIR and user $RUN_USER (remove manually if wanted)."
    exit 0
fi

command -v python3 >/dev/null || die "python3 not found (apt install python3 / dnf install python3)"
command -v flock   >/dev/null || die "flock not found (part of util-linux)"
if ! command -v cron >/dev/null && ! command -v crond >/dev/null; then
    echo "WARNING: no cron daemon found (apt install cron / dnf install cronie), the schedule won't run"
fi

# 1. service user (no login shell, no home)
if ! id -u "$RUN_USER" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "$RUN_USER"
    echo "Created user $RUN_USER"
fi

# 2. folders
mkdir -p "$APP_DIR" "$ETC_DIR" "$DATA_DIR/reports" "$LOG_DIR"

# 3. script + venv
install -m 0755 "$SRC_DIR/wazuh_weekly_report.py" "$APP_DIR/"
install -m 0644 "$SRC_DIR/requirements.txt" "$APP_DIR/"
if [ ! -x "$APP_DIR/venv/bin/python" ]; then
    python3 -m venv "$APP_DIR/venv" \
        || die "could not create venv (Debian/Ubuntu: apt install python3-venv)"
fi
"$APP_DIR/venv/bin/pip" install -q --disable-pip-version-check -r "$APP_DIR/requirements.txt"

# 4. config (never overwrite an existing one, it holds the password)
NEW_CONFIG=0
if [ ! -f "$ETC_DIR/wazuh-report.env" ]; then
    install -m 0600 "$SRC_DIR/wazuh-report.env.example" "$ETC_DIR/wazuh-report.env"
    NEW_CONFIG=1
fi

chown -R "$RUN_USER:$RUN_USER" "$ETC_DIR" "$DATA_DIR" "$LOG_DIR"
chmod 0700 "$ETC_DIR"
chmod 0600 "$ETC_DIR/wazuh-report.env"

# 5. cron + logrotate (cron.d files must be root-owned and not group/world-writable)
install -o root -g root -m 0644 "$SRC_DIR/cron/wazuh-report" "$CRON_FILE"
if [ -d /etc/logrotate.d ]; then
    install -o root -g root -m 0644 "$SRC_DIR/cron/wazuh-report.logrotate" "$LOGROTATE_FILE"
fi

echo
echo "Installed. Schedule: $(grep -E '^[[:space:]]*[0-9*]' "$CRON_FILE" | awk '{print $1,$2,$3,$4,$5}') (see $CRON_FILE)"
[ "$NEW_CONFIG" -eq 1 ] && echo "NEXT: edit $ETC_DIR/wazuh-report.env (indexer URL, user, password)"
echo "Test run:  sudo -u $RUN_USER $APP_DIR/venv/bin/python $APP_DIR/wazuh_weekly_report.py --env $ETC_DIR/wazuh-report.env -v"
echo "Logs:      $LOG_DIR/report.log    Reports: $DATA_DIR/reports/"
