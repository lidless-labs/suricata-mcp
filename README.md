# suricata-mcp

## What it does

suricata-mcp gives an MCP client tools to query Suricata EVE JSON and Zeek logs over stdio or Streamable HTTP. An analyst can look up an alert by Suricata rule SID, trace its IP pair through flow and protocol records, and find Zeek connections, DNS, HTTP, and TLS records in the same time window. The server also reads rule files and live Suricata counters, and can query MISP or send findings to TheHive when configured.

## Install

Version 3.0.0 requires Node.js 22 or newer. Add this entry to an MCP client that accepts `mcpServers` configuration.

```json
{
  "mcpServers": {
    "suricata": {
      "command": "npx",
      "args": ["-y", "suricata-mcp@3.0.0"]
    }
  }
}
```

To install the three executables on your PATH, run `npm install -g suricata-mcp@3.0.0`. Both `suricatactl` and `suricatactrl` offer local status, alert, flow, DNS, and beaconing commands. Run either with `--help` to see the arguments.

The installed `suricata-mcp`, `suricatactl mcp`, `suricatactrl mcp`, and `node dist/index.js` (from the package directory) all start the stdio server by default. Each reports `suricata-mcp` version `3.0.0` and lists the same 45 tools.

### Upgrade from 2.x

- The package removed JavaScript exports such as `createSuricataMcpServer`, `serveMcp`, and `QueryEngine`. Importing `dist/index.js` starts the stdio server. Connect using the `suricata-mcp` executable.
- Read external MCP results as bounded JSON objects. Check the top-level `_provenance` metadata and read arrays and scalar values from `data`.
- Supply query time bounds as ISO 8601 date-times with `Z` or a numeric UTC offset, for example `2026-01-01T00:00:00Z`.
- Pass a bare filename to PCAP replay. Version 3.0.0 rejects invalid names instead of rewriting them. See the [changelog](CHANGELOG.md) for the release details.

## Configure

Pass these variables in the MCP server entry's `env` object or in the environment that launches the process. Give that process read access to the logs and rule files it needs. Live socket tools require access to the configured Suricata Unix socket.

| Variable | Default | Use |
| --- | --- | --- |
| `SURICATA_EVE_LOG` | `/var/log/suricata/eve.json` | Primary EVE JSON file. |
| `SURICATA_EVE_ARCHIVE` | `/var/log/suricata/` | Directory to look for rotated EVE JSON, including gzip files. |
| `SURICATA_RULES_DIR` | Unset | Directory containing `.rules` files. Rule edits target `local.rules`. |
| `SURICATA_UNIX_SOCKET` | Unset | Socket path for live statistics and rule reload. |
| `SURICATA_MAX_RESULTS` | `1000` | Default result limit for EVE queries that use the query engine's default. |
| `ZEEK_LOGS_DIR` | Unset | Directory containing Zeek `conn.log`, `dns.log`, `http.log`, `ssl.log`, `files.log`, `ssh.log`, and `weird.log`. |
| `ZEEK_LOG_FORMAT` | `auto` | Detect JSON lines or TSV per file, or force `json` or `tsv`. A forced format mismatch returns an error. |
| `PCAP_DIR` | Unset | Local packet capture directory. Replay also needs Docker access and the capture available under `/pcaps` in the target container. |
| `MISP_URL`, `MISP_API_KEY` | Unset | Endpoint URL and API key for IOC lookup. |
| `THEHIVE_URL`, `THEHIVE_API_KEY` | Unset | Endpoint URL and API key for case and alert creation. |
| `SURICATA_ALLOW_MUTATION` | Off | Set to `1` to allow actions that also receive `confirm: true`. |

### Executor v2 and Streamable HTTP

Set `SURICATA_MCP_HTTP=1` to serve `/mcp` over Streamable HTTP. Set `SURICATA_MCP_HTTP_TOKEN` to a bearer token of at least 32 characters that differs from the MISP and TheHive API keys. Point Executor at `http://127.0.0.1:3121/mcp` and configure the token as its bearer credential. Use `SURICATA_MCP_HTTP_HOST` and `SURICATA_MCP_HTTP_PORT` to select another loopback address or port.

All 45 tools declare annotations. Executor requests approval for rule writes and reloads, offline PCAP replay, and TheHive writes. Those tools still require `SURICATA_ALLOW_MUTATION=1` and per-call `confirm: true`.

Tool calls have a 55-second budget, and serialized tool results are capped at 90,000 UTF-8 bytes. Offline PCAP replay stops waiting for Docker at 50 seconds or when the call budget expires, whichever comes first. Container-side analysis may continue after the local Docker client stops. Verify the outcome before retrying.

## Tools

The MCP tool list includes all 45 tools, including those that need optional inputs. Use the client's tool list to see each input schema.

| Area | Tools |
| --- | --- |
| Alerts | `suricata_query_alerts`, `suricata_alert_summary`, `suricata_top_alerts`, `suricata_alert_timeline` |
| Flows | `suricata_query_flows`, `suricata_flow_summary` |
| EVE protocols and files | `suricata_query_dns`, `suricata_query_http`, `suricata_query_tls`, `suricata_query_ssh`, `suricata_query_fileinfo`, `suricata_query_anomalies` |
| Rule files and Docker reload | `suricata_search_rules`, `suricata_rule_stats`, `suricata_create_rule`, `suricata_toggle_rule`, `suricata_reload_rules_docker` |
| EVE engine statistics | `suricata_engine_stats` |
| Live Unix socket | `suricata_iface_stat`, `suricata_uptime`, `suricata_ruleset_stats`, `suricata_ruleset_failed_rules`, `suricata_dump_counters`, `suricata_reload_rules` |
| Investigation | `suricata_investigate_host`, `suricata_investigate_alert`, `correlate_alert_with_zeek` |
| Detection analytics | `suricata_beaconing_detection`, `suricata_dga_detection`, `suricata_exfiltration_detection`, `suricata_lateral_movement_detection` |
| Zeek | `zeek_query_connections`, `zeek_query_dns`, `zeek_query_http`, `zeek_query_ssl`, `zeek_query_files`, `zeek_query_ssh`, `zeek_query_weird`, `zeek_connection_summary` |
| Packet captures | `pcap_list`, `pcap_replay_suricata`, `pcap_replay_zeek` |
| MISP and TheHive | `misp_search_ioc`, `thehive_create_case`, `thehive_create_alert` |

MCP clients can also list five resources and five prompts, including the EVE event-type reference, the sanitized configuration resource, and the alert investigation prompt.

The alert query takes the following path through the EVE reader, query engine, and response formatter.

```mermaid
flowchart LR
    A["Primary EVE file and rotated logs"] --> B["Parse alert records within the time bounds"]
    B --> C["Keep up to 10 times the query limit"]
    C --> D["Apply remaining filters and stop at the query limit"]
    D --> E["Return bounded JSON with provenance"]
```

For that query, an explicit `limit` overrides `SURICATA_MAX_RESULTS`. Zeek record queries default to 100 rows, and MISP lookups request 25 results by default. The response formatter applies separate caps, so the reported match count can exceed the number of records returned.

## Safety

The server runs read-only by default. Rule creation and toggling, reloads over the Unix socket or Docker, PCAP replay, and TheHive case or alert creation require both `SURICATA_ALLOW_MUTATION=1` and `confirm: true` on the call. MISP lookups and TheHive writes require their configured URL and key. Both clients refuse HTTP redirects.

MCP responses containing external data mark it with `_provenance.trust: "untrusted"` and a `_provenance.notice` that tells clients to treat the values as data. This includes text from logs, rules, files, sockets, and configured HTTP endpoints. The formatter uses a 60 KiB budget, up to 100 entries per collection, and a 2,048-code-unit string limit. Check `_provenance.truncated` for data omitted by the formatter. The query limits apply before formatting.

## Development

From a checkout with Node.js 22 or newer, run these commands.

```bash
npm ci
npm run typecheck
npm run build
npm test
npm run test:package
```

The package check installs a locally packed tarball and compares the handshake and tool schemas across all four stdio launch paths. To start the rebuilt server against the bundled EVE, rule, and Zeek fixtures, run this from the checkout root.

```bash
SURICATA_EVE_LOG=test-data/eve.json \
SURICATA_EVE_ARCHIVE=test-data \
SURICATA_RULES_DIR=test-data \
ZEEK_LOGS_DIR=test-data \
npm start
```

See [Contributing](CONTRIBUTING.md), [Security](SECURITY.md), and the [MIT license](LICENSE).
