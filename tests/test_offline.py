"""Offline test: builds a workbook from canned indexer responses (no Wazuh needed).

Run:  python -m unittest discover -s tests
"""
import datetime as dt
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import wazuh_weekly_report as w  # noqa: E402
from openpyxl import load_workbook  # noqa: E402


def b(key, n, **extra):
    return dict(key=key, doc_count=n, **extra)


MITRE_SRC = {"rule": {"mitre": {"id": ["T1110.001", "T1021.004"],
                                "technique": ["Password Guessing", "SSH"],
                                "tactic": ["Credential Access", "Lateral Movement"]}}}
AGGS = {"hits": {"total": {"value": 1234}}, "aggregations": {
    "unique_agents": {"value": 5}, "unique_rules": {"value": 40}, "high": {"doc_count": 12},
    "per_day": {"buckets": [dict(key_as_string="2026-11-23T00:00:00.000Z", doc_count=200,
                                 high={"doc_count": 2})]},
    "by_level": {"buckets": [b(12, 12), b(5, 1000)]},
    "by_rule": {"buckets": [b("5710", 300,
                              desc={"buckets": [{"key": "sshd: Attempt to login using a non-existent user"}]},
                              max_level={"value": 5.0}, agents={"value": 2})]},
    "by_agent": {"buckets": [b("web01", 900, max_level={"value": 12.0}, high={"doc_count": 10})]},
    "by_mitre": {"buckets": [b("T1021.004", 300, sample={"hits": {"hits": [{"_source": MITRE_SRC}]}})]},
    "by_srcip": {"buckets": [b("10.0.0.5", 280, max_level={"value": 10.0})]},
}}
RAW = [{"timestamp": "2026-11-24T10:00:00.123+0000",
        "agent": {"id": "001", "name": "web01", "ip": "10.0.0.2"},
        "rule": {"id": "5712", "level": 10, "description": "brute force", "groups": ["syslog", "sshd"],
                 "mitre": MITRE_SRC["rule"]["mitre"]},
        "data": {"srcip": "10.0.0.5"}, "location": "/var/log/auth.log",
        "full_log": "bad\x00\x07 chars"}]
CFG = {"index": "wazuh-alerts-*", "high_level": 12, "raw_min_level": 7}


class OfflineReportTest(unittest.TestCase):
    def test_workbook(self):
        end = dt.datetime(2026, 11, 30, tzinfo=dt.timezone.utc)
        frames = w.build_frames(AGGS, iter(RAW), end - dt.timedelta(days=7), end, CFG)
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "r.xlsx"
            w.write_excel(frames, out, 12)
            wb = load_workbook(out)
            self.assertEqual(wb.sheetnames, ["Overview", "Per Day", "By Level", "Top Rules",
                                             "Top Agents", "MITRE", "Top Src IPs", "Alerts"])
            # MITRE ID is paired with the right name by list position
            self.assertEqual([c.value for c in wb["MITRE"][2]][:2], ["T1021.004", "SSH"])
            alert = [c.value for c in wb["Alerts"][2]]
            self.assertEqual(alert[2], "web01")
            self.assertEqual(alert[-1], "bad chars")  # control chars stripped
            self.assertEqual(wb["Alerts"].freeze_panes, "A2")

    def test_empty_period(self):
        aggs = {"hits": {"total": {"value": 0}}, "aggregations": {
            k: {"buckets": []} for k in ("per_day", "by_level", "by_rule", "by_agent", "by_mitre", "by_srcip")}}
        aggs["aggregations"].update(unique_agents={"value": 0}, unique_rules={"value": 0},
                                    high={"doc_count": 0})
        end = dt.datetime(2026, 11, 30, tzinfo=dt.timezone.utc)
        frames = w.build_frames(aggs, iter([]), end - dt.timedelta(days=7), end, CFG)
        with tempfile.TemporaryDirectory() as d:
            w.write_excel(frames, Path(d) / "r.xlsx", 12)
            wb = load_workbook(Path(d) / "r.xlsx")
            self.assertEqual(wb["Alerts"]["A2"].value, "No data for this period")


if __name__ == "__main__":
    unittest.main()
