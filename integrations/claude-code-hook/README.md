# MCP Server Trust Oracle — Claude Code PreToolUse hook (MIT)

Guards MCP server installs and MCP client config changes before Claude Code runs them.

- **Bash:** `claude mcp add ...`, `claude mcp add-json ...`, and `npx`/`uvx`/`bunx` launches of MCP server packages.
- **Write / Edit / MultiEdit:** `.mcp.json`, `mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`.

Single servers use `POST /v1/verify_mcp_trust` (free: 10/day/IP). Config files use free per-server `verify_mcp_trust` calls unless `MCPTRUST_PAYMENT_SIGNATURE` (x402 v2) is set, in which case the paid `audit_mcp_config` ($0.02, max 25 servers) is used.

| Verdict | Hook behavior |
| --- | --- |
| BLOCK | deny (`permissionDecision: "deny"`, exit 2) |
| WARN | allow, with the reasons as additional context |
| ALLOW | allow |
| timeout / 402 / 429 / 5xx / malformed JSON / invalid receipt | fail open with a stderr diagnostic; `MCPTRUST_FAIL_MODE=closed` denies instead |

Receipts are verified against `/.well-known/mcptrust-jwks.json` (kid `mcptrust-ed25519-2026-12`) unless `MCPTRUST_VERIFY_RECEIPTS=false`.

## Install

```bash
mkdir -p .claude/hooks
cp mcptrust-hook.mjs verify-receipt.mjs .claude/hooks/
# merge settings.snippet.json into .claude/settings.json
```

Environment: `MCPTRUST_API_URL`, `MCPTRUST_TIMEOUT_MS` (default 5000), `MCPTRUST_FAIL_MODE` (`open`|`closed`), `MCPTRUST_PAYMENT_SIGNATURE`, `MCPTRUST_JWKS_URL`.

Verify a saved result: `node verify-receipt.mjs result.json $MCPTRUST_API_URL/.well-known/mcptrust-jwks.json`.

Package-level pre-install checks: DepShield Oracle — https://depshield.northstarventurestudio.com/llms.txt
