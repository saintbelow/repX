# Malware Atlas

Run `repx serve` and open **Malware Atlas** on the home page, or go to
`http://127.0.0.1:8000/atlas/`. The Atlas feeds also work with `python3 -B
site/serve.py`. The collector uses the Python 3 standard library and fetches
publisher data only when the Atlas is open. Static-only hosting needs a service
for the same-origin `/api/atlas/` routes.

The globe and flat map adapt the projection and dotted land mask from
IEEE-SB-Website’s enrollment globe. Country markers use approximate positions
from [Google’s DSPL country
table](https://github.com/google/dspl/blob/master/samples/google/canonical/countries.csv).
The searchable list includes observations without map coordinates.

| Layer | What a country represents | Update cadence |
|---|---|---|
| Botnet sinkholes | IPs seen contacting sinkholes. Select a malware tag to query its country distribution for the same observation day. Tags may overlap. | [Shadowserver](https://dashboard.shadowserver.org/) publishes daily. repX checks hourly. |
| Botnet controllers | Hosting country of an endpoint reported for a tracked family. The last observation date stays visible for historical entries. | [Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) checked hourly. |
| Ransomware claims | Victim country for a claim recorded under the publishing group’s name. | [Ransomware.live](https://www.ransomware.live/) recent feed checked every two minutes. |
| Live sensor | Country of the host observed by your sensor. | Local log polled every two seconds while the layer is open. |

To connect a sensor, start either server with `REPX_SENSOR_LOG` pointing to its
newline-delimited JSON log. For Suricata EVE, repX reads alerts tagged with
`alert.metadata.malware_family`, counts each event under its first family, and
uses `src_geoip.country_iso_code` if your pipeline provides it. Alerts without
that enrichment appear under Unspecified country. For a custom sensor, each
observation has a stable string `id`, an ISO 8601 `observed_at` with a UTC
offset, a `family`, and an optional two-letter `country`. Use the observed
host’s country. For example, a sensor adapter could emit:

```json
{"id":"example-event-1","observed_at":"2026-12-14T12:00:00Z","family":"Example family","country":"IN"}
```

The live layer counts distinct events in the past 15 minutes from the newest 2
MiB of complete lines. The server sends aggregate counts and times to the
browser. Each public feed retains its most recent successful response in the
user's cache if a refresh fails. Locations describe the observed devices,
hosting infrastructure or reported victims. An individual operator’s identity
requires independent attribution evidence.
