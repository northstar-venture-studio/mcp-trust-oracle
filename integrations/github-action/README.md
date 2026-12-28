# MCP Server Trust Oracle — GitHub Action (MIT)

Audits MCP client config files in pull requests: `.mcp.json`, `mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`.

```yaml
- uses: Northstar-venture-studio/mcp-trust-oracle/integrations/github-action@v1
  with:
    fail-on: block
    verify-receipts: "true"
    # payment-signature: ${{ secrets.MCPTRUST_X402_PAYMENT }}  # optional, enables paid audit_mcp_config ($0.02)
```

Without `payment-signature`, each configured server is checked with free `verify_mcp_trust` (10/day/IP). With it, each config (max 25 servers) is sent to paid-only `audit_mcp_config`; on 402 or >25 servers it falls back to per-server checks.

Outputs: `block`, `warn`, `unverified`, `errors`, `invalid_receipts`. The check fails on BLOCK (default), on WARN when `fail-on: warn`, on unverified servers when `fail-on-unverified: true`, and on any invalid receipt.

Not published to GitHub Marketplace. License: MIT.
