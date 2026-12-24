#!/usr/bin/env python3
"""scripts/fetch_feeds.py without the network."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import fetch_feeds as ff  # noqa: E402

DROP = ('{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}\n'
        '{"cidr":"2a00:4c80::/29","sblid":"SBL|1#\\n","rir":"ripencc"}\n'
        '{"type":"metadata","timestamp":1,"records":2}\n')


def fox(**kw):
    rec = {"ioc": "139.180.203.104:443", "threat_type": "botnet_cc", "ioc_type": "ip:port",
           "malware_printable": "Cobalt Strike", "confidence_level": 75}
    rec.update(kw)
    return rec


class Feeds(unittest.TestCase):
    def test_drop(self):
        self.assertEqual(ff.parse_drop(DROP), [
            "cidr|1.10.16.0/20|critical|Spamhaus DROP SBL256894||drop",
            "cidr|2a00:4c80::/29|critical|Spamhaus DROP SBL 1||drop"])

    def test_drop_rejects(self):
        lines = DROP.splitlines(True)
        for bad in ("", lines[0], lines[0] + lines[2], "<html>", DROP.replace("/20", "/8"),
                    '{"type":"metadata","records":0}'):
            with self.assertRaises(Exception):
                ff.parse_drop(bad)

    def test_threatfox(self):
        data = [fox(), fox(), fox(ioc="1.1.1.1:1", confidence_level=50), fox(ioc_type="domain", ioc="x.y"),
                fox(ioc="2.2.2.2:1", threat_type="payload_delivery"), fox(ioc="[2001:db8::1]:80")]
        rows = ff.parse_threatfox(json.dumps({"query_status": "ok", "data": data}))
        self.assertEqual(rows, ["ip|139.180.203.104|critical|ThreatFox C2 Cobalt Strike|T1071|c2",
                                "ip|2001:db8::1|critical|ThreatFox C2 Cobalt Strike|T1071|c2"])
        for bad in ({"query_status": "no_result"}, {"query_status": "ok", "data": []}):
            with self.assertRaises(ValueError):
                ff.parse_threatfox(json.dumps(bad))

    def test_main(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "spamhaus_drop.csv"
            args = ["--out", d, "spamhaus_drop"]
            with mock.patch.object(ff, "http", return_value=DROP) as http:
                self.assertEqual(ff.main(args), 0)
                self.assertIn("cidr|1.10.16.0/20|", path.read_text())
                self.assertEqual(ff.main(args), 0)
                self.assertEqual(http.call_count, 2)       # v4 and v6, once
            before = path.read_text()
            os.utime(path, (1, 1))
            with mock.patch.object(ff, "http", side_effect=OSError("down")):
                self.assertEqual(ff.main(args), 1)
            self.assertEqual(path.read_text(), before)
            self.assertEqual(os.listdir(d), ["spamhaus_drop.csv"])
            with mock.patch.dict(os.environ, {"ABUSECH_AUTH_KEY": ""}):
                self.assertEqual(ff.main(["--check", "threatfox"]), 1)


if __name__ == "__main__":
    unittest.main()
