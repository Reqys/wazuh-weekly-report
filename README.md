# Wazuh weekly threat-hunting report → Excel

Queries the Wazuh indexer (`wazuh-alerts-*`, the data behind the Threat Hunting dashboard)
for the last 7 days and writes a formatted `.xlsx` with summary sheets + raw alerts.

## Setup (on the Wazuh server or any host that can reach port 9200)

```bash
# 1. dedicated user + folders
sudo useradd -r -s /usr/sbin/nologin wazuhreport
sudo mkdir -p /opt/wazuh-report /etc/wazuh-report /var/lib/wazuh-report/reports /var/log/wazuh-report
sudo cp wazuh_weekly_report.py requirements.txt /opt/wazuh-report/

# 2. python venv
sudo python3 -m venv /opt/wazuh-report/venv
sudo /opt/wazuh-report/venv/bin/pip install -r /opt/wazuh-report/requirements.txt

# 3. config (contains a password -> lock it down)
sudo cp wazuh-report.env.example /etc/wazuh-report/wazuh-report.env
sudo nano /etc/wazuh-report/wazuh-report.env
sudo chown -R wazuhreport: /etc/wazuh-report /var/lib/wazuh-report /var/log/wazuh-report
sudo chmod 600 /etc/wazuh-report/wazuh-report.env
# if using WAZUH_CA_CERT, make sure wazuhreport can read root-ca.pem (or copy it to /etc/wazuh-report/)

# 4. test run
sudo -u wazuhreport /opt/wazuh-report/venv/bin/python /opt/wazuh-report/wazuh_weekly_report.py \
     --env /etc/wazuh-report/wazuh-report.env -v

# 5. schedule
sudo crontab -u wazuhreport crontab.txt
```

## Read-only indexer user (recommended over using `admin`)

In the Wazuh dashboard: **Indexer management → Security → Roles** → create role `report_reader`:
- Cluster permissions: `cluster_composite_ops_ro`
- Index permissions: index `wazuh-alerts-*`, action groups `read`
Then create internal user `report_reader` and map it to that role.

## Output sheets
Overview · Per Day · By Level · Top Rules · Top Agents · MITRE · Top Src IPs · Alerts (raw, level ≥ RAW_MIN_LEVEL)

## Options
`--days 14` change the window · `--until 2026-11-30` window end date (exclusive), e.g. to re-run a past week ·
`--out-dir ./x` override output · `-v` debug logging

## Tests
```bash
python -m unittest discover -s tests   # offline, uses canned indexer responses
```

## Local lab (Docker)
Tested against the official [wazuh-docker](https://github.com/wazuh/wazuh-docker) single-node stack (v4.14.11):

```bash
git clone -b v4.14.11 https://github.com/wazuh/wazuh-docker.git && cd wazuh-docker/single-node
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d          # indexer on :9200, dashboard on :443 (admin / SecretPassword)
```

Create `lab.env` (git-ignored):
```
WAZUH_INDEXER_URL=https://localhost:9200
WAZUH_INDEXER_USER=admin
WAZUH_INDEXER_PASSWORD=SecretPassword
WAZUH_VERIFY_TLS=false
OUTPUT_DIR=./reports
RAW_MIN_LEVEL=3
```
A fresh lab only has today's alerts, so include today in the window:
```bash
python wazuh_weekly_report.py --env lab.env --until $(date -d tomorrow +%F)
```

To get interesting alerts, have the manager watch a test log
(`<localfile><log_format>syslog</log_format><location>/var/log/test-auth.log</location></localfile>`
in `/var/ossec/etc/ossec.conf`, then `wazuh-control restart`) and append fake
`sshd: Failed password for invalid user ... from <ip>` lines to it. Wazuh will raise
brute-force (5712/5763, level 10) and "multiple failures followed by a success" (40112, level 12)
alerts with MITRE mappings.
