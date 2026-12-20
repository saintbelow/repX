"""Read public malware statistics and optional local sensor observations for repX."""

import concurrent.futures
import datetime as dt
import json
import hashlib
import os
import re
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

DASHBOARD = "https://dashboard.shadowserver.org/"
CLAIMS = "https://www.ransomware.live/latest.json"
TTL = {"sinkholes": 3600, "controllers": 3600, "claims": 120}
UTC = dt.timezone.utc
CACHE = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "repx" / "atlas-v1"


def read_url(url):
    request = Request(url, headers={"User-Agent": "repX-malware-atlas/1"})
    for attempt in range(2):
        try:
            with urlopen(request, timeout=15) as response:
                body = response.read(2_000_001)
            break
        except HTTPError:
            raise
        except (TimeoutError, URLError):
            if attempt:
                raise
    if len(body) > 2_000_000:
        raise ValueError("oversized publisher response")
    return body


def stats(chart, **params):
    params.update(source=["sinkhole", "sinkhole6"], json=1)
    url = DASHBOARD + "statistics/combined/" + chart + "/?" + urlencode(params, doseq=True)
    return json.loads(read_url(url))


def country(value):
    return value.upper() if isinstance(value, str) and re.fullmatch("[A-Za-z]{2}", value) else "ZZ"


def sinkholes():
    page = read_url(DASHBOARD).decode()
    match = re.search(r'id="stats-status-date"[^>]*>\s*"(\d{4}-\d{2}-\d{2})"', page)
    if not match:
        raise ValueError("missing publisher observation date")
    day = match[1]
    def map_for(mode):
        return stats("map", date_range="other_value", day=day, map_type=mode, data_set="count")["geo_data"]
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        totals = pool.submit(map_for, "std")
        leaders = pool.submit(map_for, "top")
        tags = pool.submit(stats, "visualisation", date_range="other_range", d1=day, d2=day,
                           dataset="unique_ips", limit=100, group_by="tag", count_as="avg",
                           style="bubble_diagram")
        tag_counts = tags.result()["words"]
        top = leaders.result()
        rows = []
        for code, item in totals.result().items():
            leader = top.get(code, {})
            rows.append({"country": country(code), "count": int(item["count"]),
                         "leader": leader.get("label"), "leaderCount": leader.get("count")})
    return {"day": day, "countries": rows, "tags": tag_counts}


def timestamp(value, *, assume_utc=False):
    moment = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if moment.tzinfo is None:
        if not assume_utc:
            raise ValueError("missing time zone")
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)


def controllers():
    rows = json.loads(read_url("https://feodotracker.abuse.ch/downloads/ipblocklist.json"))
    if not isinstance(rows, list):
        raise ValueError("invalid controller feed")
    # Distinct reported (address, port) per family. Only country aggregates leave this process.
    unique = {}
    for row in rows:
        key = (row["ip_address"], int(row["port"]), row["malware"])
        last = row.get("last_online") or row.get("first_seen")
        date = dt.date.fromisoformat(last[:10]).isoformat() if last else None
        previous = unique.get(key)
        if previous is None or (date or "") > (previous[2] or ""):
            unique[key] = (country(row.get("country")), row["malware"], date)
    counts = Counter(unique.values())
    return {"controllers": [{"country": c, "family": f, "day": day, "count": count}
                            for (c, f, day), count in counts.items()]}


def claims():
    # Only the publisher's feed is fetched. No victim, leak-site or sample URLs are followed.
    records = json.loads(read_url(CLAIMS))
    if not isinstance(records, list):
        raise ValueError("invalid publisher response")
    seen = {}
    for row in records:
        key = str(row["id"])
        seen[key] = {"id": key, "country": country(row.get("country")), "group": row.get("group") or "Unspecified",
                     "observed": timestamp(row["discovered"], assume_utc=True).isoformat()}
    return {"claims": sorted(seen.values(), key=lambda r: r["observed"], reverse=True)}


def sensor_record(row):
    """Return (deduplication key, time, family, country), or skip an unrelated EVE event."""
    if "event_type" in row:
        if row["event_type"] != "alert":
            return None
        alert = row["alert"]
        families = (alert.get("metadata") or {}).get("malware_family")
        if not families:
            return None
        family = families[0] if isinstance(families, list) else families
        when = timestamp(row["timestamp"])
        event_id = ("eve", when, row["flow_id"], alert.get("gid"), alert["signature_id"],
                    row.get("tx_id"), row.get("pcap_cnt"))
        code = (row.get("src_geoip") or {}).get("country_iso_code")
    else:
        when = timestamp(row["observed_at"])
        family, event_id, code = row["family"], row["id"], row.get("country")
        if not isinstance(event_id, str) or not event_id:
            raise ValueError("missing event ID")
    if not isinstance(family, str) or not family.strip():
        raise ValueError("missing family")
    return event_id, when, family.strip()[:100], country(code)


def sensor():
    """Summarize the latest 2 MiB of complete JSONL records from the past 15 minutes."""
    path = os.environ.get("REPX_SENSOR_LOG")
    if not path:
        return {"state": "unconfigured"}
    since = dt.datetime.now(UTC) - dt.timedelta(minutes=15)
    now = since + dt.timedelta(minutes=15)
    counts = defaultdict(Counter)
    latest = None
    invalid = 0
    ids = set()
    with open(path, "rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        start = max(0, size - 2 * 1024 * 1024)
        if start:
            stream.seek(start - 1)
            if stream.read(1) != b"\n":
                stream.readline(size - start)
        for line in stream.read(max(0, size - stream.tell())).splitlines(keepends=True):
            if not line.endswith(b"\n"):
                continue
            try:
                record = sensor_record(json.loads(line))
                if record is None:
                    continue
                event_id, when, family, code = record
                if not since <= when <= now or event_id in ids:
                    continue
                ids.add(event_id)
                counts[code][family] += 1
                latest = when if latest is None else max(latest, when)
            except (ValueError, TypeError, KeyError, AttributeError, UnicodeError):
                invalid += 1
    return {"state": "ready", "groups": counts, "latest": latest.isoformat() if latest else None,
            "invalid": invalid, "bounded": bool(start), "checked": now.isoformat()}


def snapshot(layer):
    if layer == "sensor":
        try:
            return sensor()
        except OSError:
            return {"state": "unavailable"}
    if layer.startswith("tag/"):
        tag = layer[4:]
        base = snapshot("sinkholes")
        if tag not in base.get("tags", {}):
            return {"state": "unavailable"}
        day = base["day"]
        def by_tag():
            counts = stats("map", date_range="other_value", day=day, map_type="std",
                           data_set="count", tag=tag)["geo_data"]
            return {"day": day, "countries": [
                {"country": country(k), "count": int(v["count"])} for k, v in counts.items()
            ]}
        key = hashlib.sha256(tag.encode()).hexdigest()[:24]
        return cached("tag-" + key, 3600, by_tag, day)
    if layer not in TTL:
        raise ValueError("unknown layer")
    return cached(layer, TTL[layer], {"sinkholes": sinkholes, "controllers": controllers, "claims": claims}[layer])


def cached(key, ttl, fetch, day=None):
    CACHE.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = CACHE / (key + ".json")
    try:
        data = json.loads(path.read_text())
        if day and data.get("day") != day:
            data = {}
        if time.time() - data["checkedAt"] < (60 if data["state"] != "ready" else ttl):
            return data
    except (OSError, ValueError, KeyError, TypeError):
        data = {}
    try:
        result = fetch()
        data = {**result, "state": "ready", "fetched": dt.datetime.now(UTC).isoformat()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"atlas {key}: {type(error).__name__}: publisher request failed", file=sys.stderr)
        data["state"] = "cached" if "fetched" in data else "unavailable"
    data["checkedAt"] = time.time()
    with tempfile.NamedTemporaryFile("w", dir=CACHE, delete=False) as output:
        json.dump(data, output, separators=(",", ":"), allow_nan=False)
    os.replace(output.name, path)
    return data


if __name__ == "__main__":
    print(json.dumps(snapshot(sys.argv[1]), separators=(",", ":"), allow_nan=False))
