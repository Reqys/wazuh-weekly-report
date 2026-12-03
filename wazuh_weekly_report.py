#!/usr/bin/env python3
"""
Weekly Wazuh threat-hunting report -> Excel (.xlsx)

Pulls alerts for the last N days from the Wazuh indexer (wazuh-alerts-*),
which is the same data the "Threat Hunting" dashboard shows, and writes:

  Overview     - period, totals, high-severity count, unique agents/rules
  Per Day      - alerts per day + level >= 12 per day
  By Level     - alert count per rule.level
  Top Rules    - top rules with description, max level, affected agents
  Top Agents   - noisiest agents + their high-severity alert count
  MITRE        - top ATT&CK techniques / tactics
  Top Src IPs  - top data.srcip values
  Alerts       - raw alerts with level >= RAW_MIN_LEVEL (capped at MAX_ROWS)

Summary sheets are computed by indexer aggregations, so they stay accurate
even if the raw "Alerts" sheet gets capped.

Usage:
  python3 wazuh_weekly_report.py --env /etc/wazuh-report/wazuh-report.env
  python3 wazuh_weekly_report.py --env ./wazuh-report.env --days 7 --out-dir ./reports
"""
import argparse
import datetime as dt
import logging
import os
import sys
from pathlib import Path

import pandas as pd
import requests
import urllib3
from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
from openpyxl.formatting.rule import CellIsRule
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter

log = logging.getLogger("wazuh-report")

EXCEL_CELL_LIMIT = 32_000  # Excel max is 32,767 chars per cell


# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #
def load_env_file(path):
    """Minimal KEY=VALUE parser (no external dotenv dependency)."""
    cfg = {}
    if not path:
        return cfg
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        cfg[key.strip()] = val.strip().strip('"').strip("'")
    return cfg


def get_config(args):
    file_cfg = load_env_file(args.env)

    def opt(key, default=None):
        # real environment variables override the env file
        return os.environ.get(key, file_cfg.get(key, default))

    cfg = {
        "url": opt("WAZUH_INDEXER_URL", "https://localhost:9200").rstrip("/"),
        "user": opt("WAZUH_INDEXER_USER"),
        "password": opt("WAZUH_INDEXER_PASSWORD"),
        "index": opt("WAZUH_INDEX", "wazuh-alerts-*"),
        "verify": opt("WAZUH_VERIFY_TLS", "false").lower() in ("1", "true", "yes"),
        "ca_cert": opt("WAZUH_CA_CERT"),  # path to root-ca.pem, if you have it
        "raw_min_level": int(opt("RAW_MIN_LEVEL", "7")),
        "high_level": int(opt("HIGH_LEVEL", "12")),
        "max_rows": int(opt("MAX_ROWS", "200000")),
        "out_dir": Path(args.out_dir or opt("OUTPUT_DIR", "./reports")),
        "keep_weeks": int(opt("KEEP_WEEKS", "12")),
        "days": args.days,
    }
    if not cfg["user"] or not cfg["password"]:
        sys.exit("WAZUH_INDEXER_USER / WAZUH_INDEXER_PASSWORD are not set")
    return cfg


# --------------------------------------------------------------------------- #
# Indexer client
# --------------------------------------------------------------------------- #
class Indexer:
    def __init__(self, cfg):
        self.base = cfg["url"]
        self.index = cfg["index"]
        self.s = requests.Session()
        self.s.auth = (cfg["user"], cfg["password"])
        self.s.headers["Content-Type"] = "application/json"
        if cfg["ca_cert"]:
            self.s.verify = cfg["ca_cert"]
        else:
            self.s.verify = cfg["verify"]
            if not cfg["verify"]:
                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def _req(self, method, path, **kw):
        r = self.s.request(method, f"{self.base}{path}", timeout=120, **kw)
        if r.status_code >= 400:
            raise RuntimeError(f"{method} {path} -> {r.status_code}: {r.text[:500]}")
        return r.json() if r.content else {}

    def search(self, body, params=None):
        return self._req("POST", f"/{self.index}/_search", json=body, params=params)

    def scroll_all(self, body, max_rows, page_size=5000):
        """Yield hits using the scroll API until exhausted or max_rows reached."""
        body = dict(body, size=page_size)
        res = self.search(body, params={"scroll": "2m"})
        scroll_id = res.get("_scroll_id")
        fetched = 0
        try:
            while True:
                hits = res["hits"]["hits"]
                if not hits:
                    break
                for h in hits:
                    if fetched >= max_rows:
                        log.warning("MAX_ROWS (%d) reached, raw sheet truncated", max_rows)
                        return
                    fetched += 1
                    yield h["_source"]
                res = self._req("POST", "/_search/scroll",
                                json={"scroll": "2m", "scroll_id": scroll_id})
                scroll_id = res.get("_scroll_id", scroll_id)
        finally:
            if scroll_id:
                try:
                    self._req("DELETE", "/_search/scroll", json={"scroll_id": scroll_id})
                except Exception:  # cleanup is best-effort
                    pass


# --------------------------------------------------------------------------- #
# Queries
# --------------------------------------------------------------------------- #
def time_filter(start, end):
    return {"range": {"timestamp": {
        "gte": start.isoformat(), "lt": end.isoformat(), "format": "strict_date_optional_time"}}}


def run_aggregations(idx, start, end, high):
    high_filter = {"range": {"rule.level": {"gte": high}}}
    body = {
        "size": 0,
        "track_total_hits": True,
        "query": {"bool": {"filter": [time_filter(start, end)]}},
        "aggs": {
            "unique_agents": {"cardinality": {"field": "agent.name"}},
            "unique_rules": {"cardinality": {"field": "rule.id"}},
            "high": {"filter": high_filter},
            "per_day": {
                "date_histogram": {"field": "timestamp", "calendar_interval": "day",
                                   "min_doc_count": 0,
                                   "extended_bounds": {"min": start.isoformat(),
                                                       "max": (end - dt.timedelta(seconds=1)).isoformat()}},
                "aggs": {"high": {"filter": high_filter}},
            },
            "by_level": {"terms": {"field": "rule.level", "size": 20,
                                   "order": {"_key": "desc"}}},
            "by_rule": {
                "terms": {"field": "rule.id", "size": 50},
                "aggs": {
                    "desc": {"terms": {"field": "rule.description", "size": 1}},
                    "max_level": {"max": {"field": "rule.level"}},
                    "agents": {"cardinality": {"field": "agent.name"}},
                },
            },
            "by_agent": {
                "terms": {"field": "agent.name", "size": 50},
                "aggs": {
                    "max_level": {"max": {"field": "rule.level"}},
                    "high": {"filter": high_filter},
                },
            },
            # Group by technique ID. rule.mitre.id / .technique are parallel arrays, so
            # one sample doc is used to map the ID to its name by list position.
            "by_mitre": {
                "terms": {"field": "rule.mitre.id", "size": 30},
                "aggs": {
                    "sample": {"top_hits": {"size": 1, "_source": ["rule.mitre"]}},
                },
            },
            "by_srcip": {
                "terms": {"field": "data.srcip", "size": 30},
                "aggs": {"max_level": {"max": {"field": "rule.level"}}},
            },
        },
    }
    return idx.search(body)


def fetch_raw(idx, start, end, min_level, max_rows):
    body = {
        "query": {"bool": {"filter": [
            time_filter(start, end),
            {"range": {"rule.level": {"gte": min_level}}},
        ]}},
        "sort": [{"timestamp": "asc"}],
        "_source": ["timestamp", "agent", "rule", "data.srcip", "data.srcuser",
                    "data.dstuser", "data.win.system.eventID", "location", "full_log"],
    }
    return idx.scroll_all(body, max_rows)


# --------------------------------------------------------------------------- #
# Shaping data
# --------------------------------------------------------------------------- #
def dig(d, path, default=None):
    for key in path.split("."):
        if not isinstance(d, dict):
            return default
        d = d.get(key)
        if d is None:
            return default
    return d


def as_text(v):
    if v is None:
        return ""
    if isinstance(v, list):
        return ", ".join(str(x) for x in v)
    return str(v)


def first_key(bucket, sub):
    b = bucket.get(sub, {}).get("buckets", [])
    return b[0]["key"] if b else ""


def mitre_name(bucket):
    """Technique name for bucket's ID, matched by position in the sample alert."""
    src = bucket["sample"]["hits"]["hits"][0]["_source"]
    ids = dig(src, "rule.mitre.id") or []
    names = dig(src, "rule.mitre.technique") or []
    ids = ids if isinstance(ids, list) else [ids]
    names = names if isinstance(names, list) else [names]
    if bucket["key"] in ids and ids.index(bucket["key"]) < len(names):
        return names[ids.index(bucket["key"])]
    return ""


def build_frames(aggs_res, raw_iter, start, end, cfg):
    a = aggs_res["aggregations"]
    total = aggs_res["hits"]["total"]["value"]

    overview = pd.DataFrame([
        ("Period start (UTC)", start.strftime("%Y-%m-%d %H:%M")),
        ("Period end (UTC)", end.strftime("%Y-%m-%d %H:%M")),
        ("Generated at (UTC)", dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M")),
        ("Index", cfg["index"]),
        ("Total alerts", total),
        (f"High severity alerts (level >= {cfg['high_level']})", a["high"]["doc_count"]),
        ("Unique agents (approx.)", a["unique_agents"]["value"]),
        ("Unique rules (approx.)", a["unique_rules"]["value"]),
        ("Raw sheet filter", f"rule.level >= {cfg['raw_min_level']}"),
    ], columns=["Metric", "Value"])

    per_day = pd.DataFrame([{
        "Date": b["key_as_string"][:10],
        "Alerts": b["doc_count"],
        f"Level >= {cfg['high_level']}": b["high"]["doc_count"],
    } for b in a["per_day"]["buckets"]])

    by_level = pd.DataFrame([{
        "Level": b["key"], "Alerts": b["doc_count"],
        "% of total": round(100 * b["doc_count"] / total, 2) if total else 0,
    } for b in a["by_level"]["buckets"]])

    top_rules = pd.DataFrame([{
        "Rule ID": b["key"],
        "Description": first_key(b, "desc"),
        "Max level": int(b["max_level"]["value"] or 0),
        "Alerts": b["doc_count"],
        "Agents affected": b["agents"]["value"],
    } for b in a["by_rule"]["buckets"]])

    top_agents = pd.DataFrame([{
        "Agent": b["key"],
        "Alerts": b["doc_count"],
        f"Level >= {cfg['high_level']}": b["high"]["doc_count"],
        "Max level": int(b["max_level"]["value"] or 0),
    } for b in a["by_agent"]["buckets"]])

    mitre = pd.DataFrame([{
        "Technique ID": b["key"],
        "Technique": mitre_name(b),
        "Tactics (rule)": as_text(dig(b["sample"]["hits"]["hits"][0]["_source"], "rule.mitre.tactic")),
        "Alerts": b["doc_count"],
    } for b in a["by_mitre"]["buckets"]])

    src_ips = pd.DataFrame([{
        "Source IP": b["key"], "Alerts": b["doc_count"],
        "Max level": int(b["max_level"]["value"] or 0),
    } for b in a["by_srcip"]["buckets"]])

    rows = []
    for src in raw_iter:
        rows.append({
            "Timestamp (UTC)": dig(src, "timestamp"),
            "Agent ID": dig(src, "agent.id"),
            "Agent": dig(src, "agent.name"),
            "Agent IP": dig(src, "agent.ip"),
            "Rule ID": dig(src, "rule.id"),
            "Level": dig(src, "rule.level"),
            "Description": dig(src, "rule.description"),
            "Groups": as_text(dig(src, "rule.groups")),
            "MITRE ID": as_text(dig(src, "rule.mitre.id")),
            "MITRE Tactic": as_text(dig(src, "rule.mitre.tactic")),
            "MITRE Technique": as_text(dig(src, "rule.mitre.technique")),
            "Src IP": dig(src, "data.srcip"),
            "Src user": dig(src, "data.srcuser"),
            "Dst user": dig(src, "data.dstuser"),
            "Win Event ID": dig(src, "data.win.system.eventID"),
            "Location": dig(src, "location"),
            "Full log": (dig(src, "full_log") or "")[:EXCEL_CELL_LIMIT],
        })
    alerts = pd.DataFrame(rows)
    if not alerts.empty:
        # Excel can't store tz-aware datetimes -> convert to naive UTC
        alerts["Timestamp (UTC)"] = (pd.to_datetime(alerts["Timestamp (UTC)"], utc=True, errors="coerce")
                                     .dt.tz_localize(None))
        alerts["Level"] = pd.to_numeric(alerts["Level"], errors="coerce")
    log.info("Fetched %d raw alerts (level >= %d)", len(alerts), cfg["raw_min_level"])

    return {
        "Overview": overview, "Per Day": per_day, "By Level": by_level,
        "Top Rules": top_rules, "Top Agents": top_agents, "MITRE": mitre,
        "Top Src IPs": src_ips, "Alerts": alerts,
    }


# --------------------------------------------------------------------------- #
# Excel output
# --------------------------------------------------------------------------- #
def clean_for_excel(df):
    """Strip control characters that make openpyxl raise IllegalCharacterError."""
    for col in df.select_dtypes(include=["object", "string"]).columns:
        df[col] = df[col].map(lambda v: ILLEGAL_CHARACTERS_RE.sub("", v) if isinstance(v, str) else v)
    return df


def style_sheet(ws, df, high_level):
    header_font = Font(bold=True, color="FFFFFF")
    header_fill = PatternFill("solid", fgColor="1F4E78")
    for cell in ws[1]:
        cell.font = header_font
        cell.fill = header_fill
    ws.freeze_panes = "A2"
    if ws.max_row > 1:
        ws.auto_filter.ref = ws.dimensions

    # column widths: sample first 500 rows to stay fast on big sheets
    for i, col in enumerate(df.columns, start=1):
        sample = [len(str(v)) for v in df[col].head(500) if v is not None and v == v]  # v == v skips NaN
        width = max([len(str(col))] + sample)
        ws.column_dimensions[get_column_letter(i)].width = min(max(width + 2, 10), 60)

    # colour severity columns
    level_cols = [c for c in df.columns if c in ("Level", "Max level")]
    for c in level_cols:
        letter = get_column_letter(df.columns.get_loc(c) + 1)
        rng = f"{letter}2:{letter}{max(ws.max_row, 2)}"
        ws.conditional_formatting.add(rng, CellIsRule(
            operator="greaterThanOrEqual", formula=[str(high_level)],
            fill=PatternFill("solid", fgColor="F8CBAD")))
        ws.conditional_formatting.add(rng, CellIsRule(
            operator="between", formula=["7", str(high_level - 1)],
            fill=PatternFill("solid", fgColor="FFE699")))


def write_excel(frames, path, high_level):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp.xlsx")
    with pd.ExcelWriter(tmp, engine="openpyxl") as xw:
        for name, df in frames.items():
            if df.empty:
                df = pd.DataFrame({"Info": ["No data for this period"]})
            df = clean_for_excel(df.copy())
            df.to_excel(xw, sheet_name=name, index=False)
            style_sheet(xw.sheets[name], df, high_level)
    tmp.replace(path)  # atomic: never leave a half-written report behind
    log.info("Report written: %s", path)


def rotate(out_dir, keep_weeks):
    if keep_weeks <= 0:
        return
    reports = sorted(out_dir.glob("wazuh_threat_hunting_*.xlsx"))
    for old in reports[:-keep_weeks]:
        old.unlink()
        log.info("Deleted old report %s", old.name)


# --------------------------------------------------------------------------- #
def main():
    p = argparse.ArgumentParser(description="Weekly Wazuh threat-hunting report to Excel")
    p.add_argument("--env", help="path to KEY=VALUE config file")
    p.add_argument("--days", type=int, default=7, help="report window in days (default 7)")
    p.add_argument("--until", help="window end date YYYY-MM-DD, exclusive (default: today). "
                                   "Use it to re-run a past week")
    p.add_argument("--out-dir", help="output directory (overrides OUTPUT_DIR)")
    p.add_argument("-v", "--verbose", action="store_true")
    args = p.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    cfg = get_config(args)

    # Window ends at today 00:00 UTC -> run on Monday morning = previous Mon..Sun
    if args.until:
        end = dt.datetime.strptime(args.until, "%Y-%m-%d").replace(tzinfo=dt.timezone.utc)
    else:
        end = dt.datetime.now(dt.timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    start = end - dt.timedelta(days=cfg["days"])
    log.info("Report window: %s -> %s", start.isoformat(), end.isoformat())

    idx = Indexer(cfg)
    aggs = run_aggregations(idx, start, end, cfg["high_level"])
    raw = fetch_raw(idx, start, end, cfg["raw_min_level"], cfg["max_rows"])
    frames = build_frames(aggs, raw, start, end, cfg)

    fname = f"wazuh_threat_hunting_{start:%Y-%m-%d}_to_{(end - dt.timedelta(days=1)):%Y-%m-%d}.xlsx"
    write_excel(frames, cfg["out_dir"] / fname, cfg["high_level"])
    rotate(cfg["out_dir"], cfg["keep_weeks"])


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        log.exception("Report failed: %s", e)
        sys.exit(1)
