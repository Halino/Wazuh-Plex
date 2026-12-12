# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Changed
- Decode IPv4 and IPv6 peers, distinguish requests from completions, and omit
  query strings and fragments from the decoded `plex_url`.
- Correlate completed 401/403 responses from the same peer and log location.
  Keep loopback denials visible by default and provide an opt-in `110302` rule
  for a verified local unauthenticated probe.
- Keep HTTP log text out of account rules and preserve explicit security and
  stability diagnostics with a request prefix.
- Document selective forwarding, fresh source verification and privacy-aware
  investigation of HTTP denial bursts.

### Added
- Initial release: Plex Media Server decoders and rules for Wazuh.
- **Decoder** `plex`: content-based parser for `Plex Media Server.log` lines
  (`[0x...] LEVEL - ...`). Extracts `plex_level` / `plex_message` from generic
  lines and `srcip` / `plex_network` (WAN/LAN) / `plex_status` / `plex_method` /
  `plex_url` from HTTP `Request:` / `Completed:` lines.
- **Rules 110300-110307**:
  - Base grouping (`110300`), silent by design because Plex logs at DEBUG and is
    very chatty.
  - HTTP access control: access denied 401/403 (`110301`), localhost self-request
    silenced (`110302`), brute-force / scan burst (`110303`, T1110).
  - Account security: security event - new device / token / auth failure /
    account locked (`110304`), account sign-in audit (`110305`).
  - Stability: critical error - corruption / crash / panic / OOM / DB locked
    (`110306`), operational transcode/request error silenced (`110307`).
- Dedicated rule ID block **110300-110307**.
- Noise-handling rules (`110302`, `110307`) so the DEBUG-level chatter and
  benign transcode/localhost traffic stay out of the alert stream.
- `tests/sample_logs.txt`, `wazuh/ossec-plex.conf.snippet`, MIT LICENSE, .gitignore.
