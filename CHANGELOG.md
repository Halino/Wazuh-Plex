# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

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
