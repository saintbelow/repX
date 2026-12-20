import datetime as dt
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import atlas


class AtlasTests(unittest.TestCase):
    def test_sensor_reads_recent_complete_events_and_deduplicates(self):
        now = dt.datetime.now(atlas.UTC)
        event = {"id": "a", "observed_at": now.isoformat(), "country": "IN", "family": "test"}
        eve = {"event_type": "alert", "timestamp": now.isoformat(), "flow_id": 3,
               "alert": {"signature_id": 8, "metadata": {"malware_family": ["sample"]}}}
        old = dict(event, id="old", observed_at=(now - dt.timedelta(hours=1)).isoformat())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "events")
            rows = [event, event, old, eve, eve, {"event_type": "flow"}, {"bad": "record"}]
            path.write_bytes(b"".join(json.dumps(r).encode() + b"\n" for r in rows) + b'{"partial"')
            with patch.dict(os.environ, REPX_SENSOR_LOG=str(path)):
                result = atlas.snapshot("sensor")
            self.assertEqual(result["invalid"], 1)
            self.assertEqual(dict(result["groups"]), {"IN": {"test": 1}, "ZZ": {"sample": 1}})
            self.assertNotIn("signature_id", json.dumps(result))

    def test_cached_failure_preserves_observation_day(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(atlas, "CACHE", Path(tmp)):
            known = atlas.cached("sample", 0, lambda: {"day": "2026-12-13"})
            def unavailable():
                raise OSError("offline")
            stale = atlas.cached("sample", 0, unavailable)
            self.assertEqual(stale["state"], "cached")
            self.assertEqual(stale["fetched"], known["fetched"])
            missing = atlas.cached("sample", 0, unavailable, "2026-12-14")
            self.assertEqual(missing["state"], "unavailable")
            self.assertNotIn("day", missing)

    def test_controller_counts_endpoints_and_preserves_last_seen_date(self):
        entry = {"ip_address": "192.0.2.1", "port": 1234, "malware": "sample",
                 "country": "DE", "last_online": "2026-01-01"}
        with patch.object(atlas, "read_url", return_value=json.dumps(
                [entry, dict(entry, last_online="2026-01-03")]).encode()):
            data = atlas.controllers()
        self.assertEqual(data["controllers"], [
            {"country": "DE", "family": "sample", "day": "2026-01-03", "count": 1}])
        self.assertNotIn("192.0.2.1", json.dumps(data))

    def test_ranked_tag_requires_an_entry_from_the_publisher(self):
        with patch.object(atlas, "cached", return_value={"tags": {"sample": 42}}), \
             patch.object(atlas, "stats") as request:
            self.assertEqual(atlas.snapshot("tag/unlisted"), {"state": "unavailable"})
            request.assert_not_called()


if __name__ == "__main__":
    unittest.main()
