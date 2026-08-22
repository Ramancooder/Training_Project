# Changelog

## Rule engine 2.0 / PhishGuard Pro

- Preserved the original Flask form route, SQLite schema, URL-only analysis workflow and existing risk bands.
- Added IDNA validation and Unicode/ASCII hostname fields to analysis reports.
- Added mixed Latin/Greek/Cyrillic hostname detection.
- Added a conservative brand-lookalike check using selected digit and visual-character substitutions plus string similarity.
- Avoided treating dotted IPv4 addresses as deep-subdomain structures.
- Added a 4,000-character URL input limit.
- Added JSON API v1: scan, history, aggregate statistics, rule catalogue and API discovery.
- Added optional API-key protection using `PHISHGUARD_API_KEY` and `X-PhishGuard-API-Key`.
- Added baseline browser security headers and improved SQLite busy-timeout/WAL configuration.
- Added configurable database location through `PHISHGUARD_DATABASE` for deployments with persistent storage.
- Preserved the larger-font dashboard styling and added IDNA ASCII hostname display when a Unicode hostname is scanned.

### Interpretation note

New lookalike, IDN and mixed-script rules are heuristics. They can flag legitimate domains and do not prove malicious ownership or behaviour. The score is not a calibrated probability and has not been validated as a real-world phishing classifier.
