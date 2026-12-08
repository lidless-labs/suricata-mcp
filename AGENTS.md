# Repository Guidance

## Definition of Done
Run these in order from the repo root, the same sequence CI uses:
```
npm run typecheck
npm run build
npm test
npm run test:package
```
A change is done only when all four exit 0, re-run after your last edit. Skip `test:package` only for changes that cannot affect the built package (docs, tests).

Run the project's checks before reporting complete. If you do not know them, read `package.json`, `CONTRIBUTING.md`, or `.github/workflows/ci.yml` instead of guessing. Report the actual results: name the command and paste any failure verbatim. If a check could not run, name the blocker. Never claim success you did not observe, and never weaken, skip, or delete a failing test to get green.

## GitHub agent attribution

Every issue body, pull request body, and GitHub comment an agent writes or edits on Solomon's behalf in this repository ends with this block. Keep the human author identity. Use the actual model, harness, and client. Credit only work performed, include the provider if a model name is ambiguous, and list each review pass. Report the exact checks and observed results above the block. Credit verification to the model that ran the checks.

```text
Sent on behalf of Solomon by <orchestrator model> via <harness> in <client>
Models used:
- Implementation/build: <model> via <harness>, or none
- Test/verification: <model> via <harness> (checks: listed above), or not run
- Review: <model> via <harness> for each pass, or none
```

Every agent-written review comment and review summary on Solomon's behalf also includes `Review by <model> via <harness> in <client>`.

## Project Shape
- TypeScript MCP server for Suricata IDS/IPS and Zeek NSM telemetry: EVE JSON log analysis and rule management. 45 tools (see README), plus prompts and resources. Stdio by default, with an opt-in loopback Streamable HTTP transport.
- Entry points: `src/mcp-bin.ts` (npm bin `suricata-mcp`, built to `dist/mcp-bin.js`), `src/cli.ts` (`suricatactl` and `suricatactrl`), and `src/index.ts`. Server wiring is in `src/mcp-server.ts` and `src/server.ts`.
- Tool modules live in `src/tools/`, detectors in `src/analytics/`, parsers in `src/parser/`, the query engine in `src/query/`, and the Unix socket client in `src/socket/`.
- `src/tool-policy.ts` owns the tier table (`TOOL_TIERS`), annotations, output bounds, and the per-call deadline. Tools register with `server.tool(name, description, schema, handler)`. Annotations come from the tier table, and tool modules never pass their own.
- `src/config.ts` parses all env vars. Configuration is env-var only. The README lists them.
- ESM throughout (`"type": "module"`). Local imports use `.js` extensions even in `.ts` sources. Node 22 or newer.
- Tests are vitest under `tests/`, run offline against fixtures in `test-data/`.

## Hard Prohibitions
- Treat any configured Suricata, Zeek, MISP, or TheHive instance as production. During development or review, never run write, reload, replay, or case-creation tools against a live instance unless the user explicitly asks for that operation in this session. Use `test-data/` and read-only calls.
- Mutating tools need both `SURICATA_ALLOW_MUTATION=1` and `confirm: true` on the call. They are rule creation and toggling, reloads (Unix socket or Docker), offline PCAP replay, and TheHive case or alert creation. Never loosen, reorder, or bypass either guard, in code or in tests. Do not set `SURICATA_ALLOW_MUTATION` yourself to make a check pass.
- Do not add a runtime dependency without a conversation first. The server ships with a deliberately small runtime set.
- No network egress without explicit operator opt-in. MISP and TheHive are the only outbound clients, they run only when their URL and key are configured, and they refuse HTTP redirects. Keep it that way.
- The HTTP transport must stay opt-in (`SURICATA_MCP_HTTP=1`), bind loopback only, and require a bearer token of at least 32 characters. The MCP token must never double as an upstream credential.
- Run child processes with argv arrays (`execFile`), never through a shell. Keep them subject to the call deadline and cancellation.
- Never put personal details, hostnames, real IP addresses, account IDs, or credentials in code, tests, fixtures, docs, or issues. Use `192.0.2.0/24` (RFC 5737) and generic names such as `misp.example.com`. Never log or commit API keys.
- Keep private data local unless the user explicitly asks otherwise. Do not run destructive commands without asking, and prefer recoverable deletes over permanent recursive deletion.
- Blocked by anything you cannot resolve (failing gate, missing credential, ambiguous requirement): report the exact blocker and stop. Do not invent a workaround that routes around a gate or a hook.

## Rules by Trigger
- Adding or removing a tool: add it to `TOOL_TIERS` in `src/tool-policy.ts` (an unlisted tool fails registration), register it with its sibling tools, add tests under `tests/`, and update the README tool tables and tool count in the same change. Open an issue first for a new tool, resource, or prompt: the tool surface is the public contract.
- New tool that mutates state or shells out: classify it `destructive` in `TOOL_TIERS`, set `openWorld` in `TOOL_OPTIONS` if it reaches an external service, and gate it behind `SURICATA_ALLOW_MUTATION` and `confirm: true`, matching the existing mutating tools.
- Renaming a tool, changing its input schema, or changing an env var is a breaking change. Raise it before doing it.
- Changing parsers, the query engine, or analytics: add or update tests with fixtures in `test-data/`. `npm run generate-eve` regenerates the mock EVE fixtures.
- Changing packaging or entry points: run `npm run build` and `npm run test:package`. The published payload is limited by `package.json` `files` to `dist`, `README.md`, and `LICENSE`. A new runtime asset outside `dist` will not ship.
- Changing `.github/workflows/`: keep actions pinned to full commit SHAs and keep permissions minimal.
- Targeted iteration: `npx vitest run tests/<file>.test.ts` while developing, but the full Definition of Done chain still gates completion.

## Publishing Boundary
- `core.hooksPath` is `hooks/`. The `pre-push` hook scans the tree with content-guard (policy `public-repo.json`) and blocks pushes on violations. The hook expects a content-guard checkout at `$CONTENT_GUARD_DIR` (default `~/repos/content-guard`).
- Hook fires on a real leak: fix the content.
- Hook fires on a known-safe string: add an inline `<!-- content-guard: allow <rule-id> -->` tag.
- Never push with `--no-verify` and never disable or bypass the hook. If it blocks, report its output verbatim.
- Do not cut releases, push tags, or publish to npm unless the user asks. `prepublishOnly` runs typecheck, test, and build. All three must pass before any publish.
- Keep local agent files out of the tree. `.gitignore` already excludes `CLAUDE.md`, `.claude/`, `.codex/`, and `.learnings/`. Do not commit session notes, logs, or memory directories.

## Git And Repo Work
- Do not revert or overwrite user changes. Do not use destructive git commands (`git reset --hard`, `git checkout --`) without explicit approval.
- Use conventional commits (`fix:`, `feat:`, `docs:`, `ci:`, and so on).
- Run the smallest meaningful verification before claiming success, and report the exact command.
- End a commit message with a `Co-Authored-By` trailer for the tool that did substantial work. This is an in-house repository, so the trailer is allowed and wanted.
- Pull request bodies state what changed, why, and the exact checks run with their results, then end with the attribution block above.

## Gotchas
- The `@lidless-labs/effect-operator-kit` dev dependency is a pinned Git dependency that builds during `npm ci`. `tsup` bundles its compiled helpers into `dist` (`noExternal`) so installed packages work with lifecycle scripts off.
- The stdio transport strips the draft-07 `$schema` from tool schemas in `src/mcp-server.ts` on purpose. Do not remove it without checking client compatibility.
- Tool results are bounded in size and each call has a deadline. A tool that returns large output must be narrowed or paginated. Do not raise the limit.
- `npm run lint` is the same command as `npm run typecheck`.
- CI runs on Node 22 and 24 and also runs `npm audit`. Do not assume a dependency bump is clean without checking.

## Memory Handoff
At the end of any substantial task that discovered durable knowledge (architecture decisions, non-obvious fixes, setup gotchas, workflow changes, reusable commands), write a handoff note to `.claude/memory-handoffs/` using that directory's `TEMPLATE.md`. If the template is missing, say so and keep the note short. Do not edit canonical memory directly, and do not create a second memory system. If nothing durable was learned, say so and write no file. When the user corrects you, record the correction and why.
