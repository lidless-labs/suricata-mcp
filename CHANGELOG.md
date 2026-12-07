# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Added opt-in loopback Streamable HTTP with bearer authentication, tool annotations for Executor v2, and a 90,000-byte tool result cap through Effect Operator Kit 0.3.1.

### Changed

- Tool calls have a 55-second budget. Offline PCAP replay gives the Docker client up to 50 seconds, subject to the remaining call budget.

## [3.0.0] - 2026-12-02

### Upgrading
- The package no longer exports JavaScript helpers such as `createSuricataMcpServer`, `serveMcp`, and `QueryEngine`. Importing `dist/index.js` starts the stdio server. Use the `suricata-mcp` executable to connect over stdio.
- Results containing external data are bounded JSON objects with a top-level `_provenance` field. Read `_provenance.trust` and `_provenance.notice` as metadata. When `_provenance.truncated` is true, the returned data is incomplete. Arrays and scalar values are under `data`.
- Query time bounds require ISO 8601 date-times with `Z` or a numeric UTC offset such as `+00:00`.

### Security
- `suricata_reload_rules_docker`, `pcap_replay_suricata`, and `pcap_replay_zeek` no longer build shell command strings. They call `docker` through `execFile` with argv arrays, so no value is ever interpreted by a shell. The reload step now reads the Suricata pid with a separate call and refuses to signal unless it is a positive integer without leading zeros (so `0`, which would signal the whole process group, and `007` are rejected). The three reload steps share one 60 second overall deadline instead of 60 seconds each.
- PCAP replay filenames are validated against a strict allowlist (letters, digits, `.`, `-`, `_`) and rejected when they do not match, instead of being silently rewritten. Names containing path separators or shell metacharacters now return `Invalid filename`.
- Added regression tests: `suricata_toggle_rule` performs no write when the confirm or mutation gate refuses, and hostile filenames (`;`, `$(...)`, backticks, pipes, path traversal) never reach the command runner.

### Changed
- The npm package requires Node.js 22 or newer.
- The MCP initialization response reports the version from the installed package manifest. CI installs the tarball and compares the reported version and tool list across the stdio entry points.
- README rewritten to the OSS adoption standard: the opening three sentences state what the server is, why it exists, and how it differs; a `npx -y suricata-mcp` MCP client config block is the lead proof; badges use the `for-the-badge` style and point at the `lidless-labs` repo; a prominent link to the project website was added; the README now lists the 45 registered tools; and "Why not query the logs directly?" and "What suricata-mcp is not" sections were added.

### Added
- Restored the `suricatactrl` and `suricatactl` commands for local status, alert, flow, DNS, and beaconing queries. Both aliases accept the `mcp` subcommand. The `suricata-mcp` command starts the dedicated stdio adapter.
- Zeek query and correlation tools now read JSON-lines and TSV logs, auto-detect the format per file, and accept `ZEEK_LOG_FORMAT=json|tsv|auto`. Format mismatches return an explicit error.
- Added read-only Unix socket tools for engine uptime, ruleset statistics, failed rules, and performance counters. Large failed-rule and counter responses are capped and marked as truncated.
- Maintainer-health files: `SECURITY.md` (vulnerability reporting, in/out-of-scope, disclosure window), `CONTRIBUTING.md` (contribution path, local dev, how to add a tool), `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), `.github/ISSUE_TEMPLATE/` bug and feature forms with `blank_issues_enabled: false` and contact links, `.github/PULL_REQUEST_TEMPLATE.md` with a no-PII / content-guard checkbox, and this changelog.
