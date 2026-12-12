# Plex Media Server parser for Wazuh

**Decoders** and **rules** so Wazuh can ingest and analyze **Plex Media Server**
logs (`Plex Media Server.log`) - HTTP access control, account security and
stability - without drowning in Plex's very chatty DEBUG output.

## What's included

| File | Purpose |
|------|--------|
| `wazuh/decoders/plex_decoders.xml` | Parse `Plex Media Server.log` lines with a hex or decimal thread ID, including HTTP requests and responses |
| `wazuh/rules/plex_rules.xml` | Individual HTTP denials, denial bursts, account security, sign-ins and critical errors |
| `wazuh/ossec-plex.conf.snippet` | Example `localfile` config to read the Plex log |
| `tests/sample_logs.txt` | Sample lines for `wazuh-logtest` |

## Log format

Plex Media Server writes one event per line to `Plex Media Server.log`:

```
[0x7f3a1c] INFO - Completed: [203.0.113.10:52012 (WAN)] 403 GET /library/sections
[0x7f3a1c] INFO - Account signed in: user example
[0x7f3a1c] ERROR - Database is locked, retrying
```

The log prefix contains a thread ID in hex (`[0x...]`) or decimal, a **level**
(INFO / WARN / ERROR / DEBUG / VERBOSE / FATAL) and a free-text message. HTTP
lines record an IPv4 or IPv6 peer, the method and the request target. The
network label is optional. Supported labels are **WAN**, **LAN**, **Loopback**,
**Subnet** and **Allowed Network (Subnet)**. Only completed responses
contribute an HTTP denial to the rules.

- HTTP lines: `plex_http_event` (Request/Completed), `srcip` (peer as logged by
  Plex), `plex_network` (label when logged), `plex_status` (HTTP code when logged),
  `plex_method`, `plex_url` (target without query string or fragment)
- Generic lines: `plex_level` (INFO/ERROR/...), `plex_message`

> The decoders match the thread ID and level, so lines decode with or without
> a leading syslog header. A Wazuh agent typically reads the file directly
> with `<localfile>`.

## Rules

| Rule ID | Level | Detects | MITRE |
|---------|-------|---------|-------|
| 110300 | 0 | Grouping (any Plex log line) - silent by design | — |
| 110301 | 3 | HTTP access denied (401 / 403) | — |
| 110302 | 0 | Optional suppression for one verified loopback probe | — |
| 110303 | 8 | 12 completed 401/403 responses in 120 seconds from the same IP, agent and log location | T1110 |
| 110304 | 8 | Account security event (new device, token invalid/expired, auth failed, account locked) | — |
| 110305 | 5 | Account sign-in (audit) | — |
| 110306 | 4 | **Critical error** (corruption / crash / panic / OOM / DB locked) | — |
| 110307 | 0 | Known transcode-start error - silenced | — |

Rule IDs use a dedicated **110300-110307** block.

Keep Plex debug logging enabled if you monitor requests, and leave verbose
logging off. Rules `110300` and `110307` keep routine traffic out of the alert
stream. The `[Req#…]` prefix also appears on genuine errors, so the presence
of a request ID alone does not silence an authentication or database diagnostic.
[Plex logging settings](https://support.plex.tv/articles/200289496-general/)

### Optional loopback probe suppression

A reverse proxy or shared relay can make remote traffic appear to come from
loopback. The default rules keep those denials visible. To quiet a confirmed
host-local unauthenticated probe on a directly accessed Plex server, enable
the commented `110302` rule in `plex_rules.xml` only after confirming the
probe has a dedicated signature. The example matches a completed
`401 GET /?probe=plex-health` from `127.0.0.1` or `::1`. A completed 401 cannot
establish which credentials a request sent. Keep the rule disabled when the
signature is shared or the origin is uncertain. Check that the exact probe is
silenced and that a `403`, a different target and a non-loopback source still
produce `110301`. Rule `110302` keeps the matched probe out of the burst count.

## Deployment

```bash
sudo cp wazuh/decoders/plex_decoders.xml /var/ossec/etc/decoders/
sudo cp wazuh/rules/plex_rules.xml       /var/ossec/etc/rules/
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
```

Then point a Wazuh agent at the Plex log file (it lives on the Plex host). See
`wazuh/ossec-plex.conf.snippet` for the `<localfile>` block and the typical log
paths on Linux, NAS and Docker.

After deploying or changing log paths, confirm that Plex writes a fresh log
entry and that the Wazuh agent can read the active file after a rotation. In
Wazuh, confirm a fresh expected Plex alert at the agent and location you
configured. Compare the original event time with its arrival time to catch
replay or backlog. Use a known, normal action that produces a Plex alert in
your environment, such as a sign-in when Plex records it. An agent connection
and a passing `wazuh-logtest` check cover different parts of the pipeline.
Investigate a silent source before drawing conclusions from missing alerts.

## Investigating bursts and sharing evidence

Rule `110303` indicates repeated denied requests and can also reflect an
expired client token. For the same time window, compare the affected agent and
location, status codes, methods, endpoint categories and any account-security
or sign-in events. Use trusted ingress logs for client attribution if a proxy
or relay is on the path. Review any successful requests or account changes
separately before escalating an incident.

`plex_url` now omits query strings and fragments. Update any local rules or
dashboards that use query values. Wazuh can still store the original line in
`full_log` or correlation context, and `plex_message` includes the original
message. Restrict access to the original Plex logs and affected Wazuh records.
If credentials may appear in the source, redact them before ingestion and
inspect a synthetic sample through alerts and archives before using the feed.
Share aggregate counts, coarse time windows and endpoint categories. Use
synthetic or consistently pseudonymized examples instead of raw logs, addresses,
account names, library identifiers, request parameters or credentials.

## Testing

```bash
/var/ossec/bin/wazuh-logtest
```

Paste, for example (no syslog header needed - the decoder is content-based):

```
[0x7f3a1c] INFO - Completed: [203.0.113.10:52012 (WAN)] 403 GET /library/sections
```

Expected: decoder `plex`, rule **110301** (access_denied, HTTP 403 from
`203.0.113.10`).

Use one fresh `wazuh-logtest` session per burst sequence. In one session, send
11 completed denials from one peer, then a completed denial from a different
peer and a successful response from the first peer. Those events should stay
at `110301` and `110300` respectively. The next completed denial from the
first peer should match `110303`. Repeat in a fresh session with IPv6 samples.
See `tests/sample_logs.txt` for the synthetic inputs.

## Compatibility

- Wazuh 4.x (uses `pcre2`).
- Plex Media Server (any recent version) writing `Plex Media Server.log`.

## License

MIT — see [LICENSE](LICENSE).
