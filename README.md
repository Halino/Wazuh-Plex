# Plex Media Server parser for Wazuh

**Decoders** and **rules** so Wazuh can ingest and analyze **Plex Media Server**
logs (`Plex Media Server.log`) - HTTP access control, account security and
stability - without drowning in Plex's very chatty DEBUG output.

## What's included

| File | Purpose |
|------|--------|
| `wazuh/decoders/plex_decoders.xml` | Parse `Plex Media Server.log` lines (`[0x...] LEVEL - ...`), including HTTP request/response lines |
| `wazuh/rules/plex_rules.xml` | HTTP access-denied, brute-force burst, account security, sign-in, critical errors |
| `wazuh/ossec-plex.conf.snippet` | Example `localfile` config to read the Plex log |
| `tests/sample_logs.txt` | Sample lines for `wazuh-logtest` |

## Log format

Plex Media Server writes one event per line to `Plex Media Server.log`:

```
[0x7f3a1c] INFO - Completed: [203.0.113.10:52012 (WAN)] 403 GET /library/sections
[0x7f3a1c] INFO - Account signed in: user alice
[0x7f3a1c] ERROR - Database is locked, retrying
```

Each line starts with a hex thread id (`[0x...]`), a log **LEVEL**
(INFO / WARN / ERROR / DEBUG / VERBOSE / FATAL) and a free-text message. HTTP
request lines (`Request:` / `Completed:`) additionally carry the client IP, the
network side (**WAN**/**LAN**), the HTTP status code, the method and the URL.

Fields extracted:

- HTTP lines: `srcip`, `plex_network` (WAN/LAN), `plex_status` (HTTP code),
  `plex_method`, `plex_url`
- Generic lines: `plex_level` (INFO/ERROR/...), `plex_message`

> The decoders are **content-based**: the prematch keys on the `[0x...] LEVEL - `
> prefix, so lines decode with **or without** a leading syslog header. A Wazuh
> agent typically reads the file directly with `<localfile>`.

## Rules

| Rule ID | Level | Detects | MITRE |
|---------|-------|---------|-------|
| 110300 | 0 | Grouping (any Plex log line) - silent by design | — |
| 110301 | 3 | HTTP access denied (401 / 403) | — |
| 110302 | 0 | 401/403 from localhost (transcoder/app self-request) - silenced | — |
| 110303 | 8 | Burst of denied accesses (12 / 120 s, same IP) - brute-force / scan | T1110 |
| 110304 | 8 | Account security event (new device, token invalid/expired, auth failed, account locked) | — |
| 110305 | 5 | Account sign-in (audit) | — |
| 110306 | 4 | **Critical error** (corruption / crash / panic / OOM / DB locked) | — |
| 110307 | 0 | Operational transcode/request error - silenced | — |

Rule IDs use a dedicated **110300-110307** block.

### Why the base is silent (DEBUG noise)

Plex logs at **DEBUG** by default and is **extremely chatty** - it writes
thousands of lines an hour: every HTTP request, every transcode step, every
timeline update. Alerting on all of it would bury the signal, so:

- **The base grouping rule `110300` is level 0** (silent). Real detections build
  on top of it - only HTTP access-denied, account-security and true crashes are
  surfaced.
- **`110307` silences transcode/request error noise.** Plex constantly logs
  `ERROR`/`FATAL` lines for benign things (`[Req#...]`, transcode session
  hiccups, `ClientProfile`, `EventSource`, `pubsub`, metadata type mismatches).
  These are silenced so they do not drown the genuine `110306` crashes
  (corruption, panic, deadlock, out-of-memory, database locked, segmentation).
- **`110302` silences localhost self-requests.** The transcoder and local apps
  routinely hit the server on `127.0.0.1` and get 401/403 as part of normal
  operation - not a security event, so it is silenced (while `110301` still
  surfaces real 401/403 from LAN/WAN clients, and `110303` correlates bursts).

You can also cut the volume at the source - see the tip in
`wazuh/ossec-plex.conf.snippet` for turning off Plex debug/verbose logging.

## Deployment

```bash
sudo cp wazuh/decoders/plex_decoders.xml /var/ossec/etc/decoders/
sudo cp wazuh/rules/plex_rules.xml       /var/ossec/etc/rules/
sudo systemctl restart wazuh-manager
```

Then point a Wazuh agent at the Plex log file (it lives on the Plex host). See
`wazuh/ossec-plex.conf.snippet` for the `<localfile>` block and the typical log
paths on Linux, NAS and Docker.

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

See `tests/sample_logs.txt` for the full set.

## Compatibility

- Wazuh 4.x (uses `pcre2`).
- Plex Media Server (any recent version) writing `Plex Media Server.log`.

## License

MIT — see [LICENSE](LICENSE).
