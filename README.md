# MCP Server Trust Oracle

**[Also available on Apify](https://apify.com/northstarventurestudio/mcp-trust-oracle)** — run this tool from Apify Store with a prefilled example, or connect to its MCP server using your Apify account.

Live MCP server identity and runtime trust for AI agents. MCP Server Trust Oracle returns deterministic, Ed25519-signed `ALLOW` / `WARN` / `BLOCK` verdicts before an agent connects to a third-party MCP server, and audits MCP client configs (`mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`) for up to 25 servers.

It checks:

- Official MCP Registry publisher identity and linked package provenance.
- `tools/list` snapshot drift (tool-poisoning and rug-pull detection).
- Permission and scope risk: shell execution, filesystem writes, credential or environment access, and network egress, plus SSRF-safe endpoint hygiene.
- Batch `mcp.json` audits with an Ed25519-signed receipt (kid `mcptrust-ed25519-2026-12`).

This repository is the free MIT integration pack: a Claude Code `PreToolUse` hook, a Cursor rule, and a GitHub Action. They call the hosted MCP Server Trust Oracle API. No API key is required for the free tier.

Package-level pre-install checks (npm, PyPI, Cargo, Go, and MCP package typosquatting, OSV malware and CVEs, install hooks) are handled by [DepShield Oracle](https://depshield.northstarventurestudio.com).

## Install the MCP server

Endpoint (Streamable HTTP, no API key): `https://mcptrust.northstarventurestudio.com/mcp`

Tools: `verify_mcp_trust` (10 free checks/day per IP, then $0.005) and `audit_mcp_config` ($0.02, paid from call #1, up to 25 servers). Paid calls settle in USDC on Base via x402.

[![Install MCP Server in Cursor](https://cursor.com/deeplink/mcp-install-dark.svg)](cursor://anysphere.cursor-deeplink/mcp/install?name=mcp-trust-oracle&config=eyJ1cmwiOiJodHRwczovL21jcHRydXN0Lm5vcnRoc3RhcnZlbnR1cmVzdHVkaW8uY29tL21jcCJ9)
[![Install in VS Code](https://img.shields.io/badge/VS_Code-Install_MCP_Server_Trust_Oracle-0098FF?logo=visualstudiocode&logoColor=white)](https://vscode.dev/redirect/mcp/install?name=mcp-trust-oracle&config=%7B%22type%22%3A%22http%22%2C%22url%22%3A%22https%3A%2F%2Fmcptrust.northstarventurestudio.com%2Fmcp%22%7D)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-northstar-venture-studio-mcp-trust-oracle-4be3f3b0/badge.svg)](https://www.tensorblock.co/mcp/servers/github-northstar-venture-studio-mcp-trust-oracle-4be3f3b0)


The Cursor badge uses the official install deeplink. GitHub does not open `cursor://` links from a rendered README, so if the badge does nothing, copy this link into your browser's address bar:

```text
cursor://anysphere.cursor-deeplink/mcp/install?name=mcp-trust-oracle&config=eyJ1cmwiOiJodHRwczovL21jcHRydXN0Lm5vcnRoc3RhcnZlbnR1cmVzdHVkaW8uY29tL21jcCJ9
```

### Claude Code

```bash
claude mcp add --transport http mcp-trust-oracle https://mcptrust.northstarventurestudio.com/mcp
```

To also block risky MCP servers before they are added, add the [PreToolUse hook](integrations/claude-code-hook/README.md).

### Cursor

Add to `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global):

```json
{
  "mcpServers": {
    "mcp-trust-oracle": {
      "url": "https://mcptrust.northstarventurestudio.com/mcp"
    }
  }
}
```

A drop-in Cursor rule is in [`integrations/cursor-rule`](integrations/cursor-rule/README.md).

### VS Code (GitHub Copilot)

Add to `.vscode/mcp.json`, or run it from a terminal:

```json
{
  "servers": {
    "mcp-trust-oracle": {
      "type": "http",
      "url": "https://mcptrust.northstarventurestudio.com/mcp"
    }
  }
}
```

```bash
code --add-mcp '{"name":"mcp-trust-oracle","type":"http","url":"https://mcptrust.northstarventurestudio.com/mcp"}'
```

### Windsurf

Add to `~/.codeium/windsurf/mcp_config.json`:

```json
{
  "mcpServers": {
    "mcp-trust-oracle": {
      "serverUrl": "https://mcptrust.northstarventurestudio.com/mcp"
    }
  }
}
```

### Cline

In Cline, open **MCP Servers**, then **Remote Servers**, and add this to the configuration:

```json
{
  "mcpServers": {
    "mcp-trust-oracle": {
      "url": "https://mcptrust.northstarventurestudio.com/mcp",
      "type": "streamableHttp"
    }
  }
}
```

### Any MCP client

```bash
curl -s https://mcptrust.northstarventurestudio.com/mcp \
  -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

### x402 over plain HTTP (no MCP client)

```bash
# Free tier: 10 single-server checks per day per IP
curl -s -X POST https://mcptrust.northstarventurestudio.com/v1/verify_mcp_trust \
  -H 'content-type: application/json' \
  -d '{"server_id":"@modelcontextprotocol/server-filesystem"}'

# Paid from call #1: HTTP 402 with a PAYMENT-REQUIRED header (x402 v2).
# Retry with a PAYMENT-SIGNATURE header; a settled response includes PAYMENT-RESPONSE.
curl -s -i -X POST https://mcptrust.northstarventurestudio.com/v1/audit_mcp_config \
  -H 'content-type: application/json' \
  -d '{"config":{"mcpServers":{"filesystem":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","/tmp"]}}}}'
```

## Integration kits

| Kit | Path | What it does |
| --- | --- | --- |
| Claude Code hook | [`integrations/claude-code-hook`](integrations/claude-code-hook/README.md) | `PreToolUse` guard for `claude mcp add`, MCP package launches, and writes to MCP config files. |
| Cursor rule | [`integrations/cursor-rule`](integrations/cursor-rule/README.md) | Tells Cursor to check third-party MCP servers and client configs before connecting or committing. |
| GitHub Action | [`integrations/github-action`](integrations/github-action/README.md) | Audits MCP client config files in pull requests. |

## Verify a receipt

Each result includes an Ed25519 receipt. Fetch the public key from [`/.well-known/mcptrust-jwks.json`](https://mcptrust.northstarventurestudio.com/.well-known/mcptrust-jwks.json) and verify with:

```bash
node integrations/claude-code-hook/verify-receipt.mjs result.json https://mcptrust.northstarventurestudio.com/.well-known/mcptrust-jwks.json
```

Exit code 0 means the signature is valid for kid `mcptrust-ed25519-2026-12`.

## Discovery

- Agent discovery: [`/llms.txt`](https://mcptrust.northstarventurestudio.com/llms.txt), [`/.well-known/mcp.json`](https://mcptrust.northstarventurestudio.com/.well-known/mcp.json), [`/.well-known/agent-card.json`](https://mcptrust.northstarventurestudio.com/.well-known/agent-card.json), [`/openapi.json`](https://mcptrust.northstarventurestudio.com/openapi.json)
- Official MCP Registry: `io.github.northstar-venture-studio/mcp-trust-oracle`
- Related oracle: [DepShield Oracle](https://depshield.northstarventurestudio.com/llms.txt)

## License

MIT. See [LICENSE](LICENSE).
