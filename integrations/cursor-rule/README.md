# MCP Server Trust Oracle — Cursor rule (MIT)

Drop-in rule that tells Cursor to check third-party MCP servers and MCP client configs with MCP Server Trust Oracle before connecting or committing.

## Install

```bash
mkdir -p .cursor/rules
cp mcptrust.mdc .cursor/rules/mcptrust.mdc
```

Optional: add the oracle as an MCP server in `.cursor/mcp.json` (after deploy):

```json
{
  "mcpServers": {
    "mcp-trust-oracle": {
      "url": "https://mcptrust.northstarventurestudio.com/mcp"
    }
  }
}
```

Nothing is posted or sent automatically. License: MIT.
