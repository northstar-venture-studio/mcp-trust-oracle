#!/usr/bin/env node
// MCP Server Trust Oracle — Claude Code PreToolUse hook (MIT, zero dependencies, Node >= 18.4).
// Guards MCP server installs and MCP client config changes:
//   - Bash: `claude mcp add ...`, `claude mcp add-json ...`, and npx/uvx launches of MCP server packages
//   - Write/Edit/MultiEdit: .mcp.json, mcp.json, claude_desktop_config.json, .cursor/mcp.json
// Single servers -> POST /v1/verify_mcp_trust (free: 10/day/IP). Config files -> free per-server
// verify_mcp_trust calls by default; audit_mcp_config ($0.02, paid-only) only when MCPTRUST_PAYMENT_SIGNATURE is set.
// BLOCK -> deny (exit 2). WARN -> allow with warning. Errors (timeout, 402, 429, 5xx, malformed JSON,
// invalid receipt) fail open with a stderr diagnostic unless MCPTRUST_FAIL_MODE=closed.
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { pathToFileURL } from "node:url";
import { verifyReceiptWithJwks, DEFAULT_JWKS_PATH } from "./verify-receipt.mjs";

export const DEFAULT_API = "https://mcptrust.northstarventurestudio.com";
export const CONFIG_FILENAMES = new Set([".mcp.json", "mcp.json", "claude_desktop_config.json"]);

const API = (process.env.MCPTRUST_API_URL || DEFAULT_API).replace(/\/+$/, "");
const TIMEOUT_MS = Number(process.env.MCPTRUST_TIMEOUT_MS || 5000);
const FAIL_CLOSED = (process.env.MCPTRUST_FAIL_MODE || "open").toLowerCase() === "closed";
const VERIFY = (process.env.MCPTRUST_VERIFY_RECEIPTS || "true").toLowerCase() !== "false";

export function isMcpConfigPath(p) {
  if (!p) return false;
  const norm = String(p).replace(/\\/g, "/");
  const b = basename(norm);
  if (CONFIG_FILENAMES.has(b)) return true;
  return /(^|\/)\.cursor\/mcp\.json$/.test(norm);
}

function tokenize(segment) {
  const tokens = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(segment))) tokens.push(m[1] ?? m[2] ?? m[3]);
  return tokens;
}

export function splitSegments(command) {
  return String(command).split(/\n|;|&&|\|\||\||&/).map((s) => s.trim()).filter(Boolean);
}

const looksLikeMcpPackage = (t) => (/(^|[\/@-])mcp|modelcontext|\/server-/i.test(t)) && !t.startsWith("-");

/** Extract MCP server ids referenced by a shell command. */
export function serversFromCommand(command) {
  const found = [];
  for (const seg of splitSegments(command)) {
    const tok = tokenize(seg);
    const i = tok.findIndex((t, idx) => t === "claude" && tok[idx + 1] === "mcp" && (tok[idx + 2] === "add" || tok[idx + 2] === "add-json"));
    if (i >= 0) {
      const sub = tok[i + 2];
      const rest = tok.slice(i + 3).filter((t) => !t.startsWith("-") || t === "--");
      if (sub === "add-json") {
        const jsonTok = tok.slice(i + 3).find((t) => t.trim().startsWith("{"));
        if (jsonTok) {
          try {
            const obj = JSON.parse(jsonTok);
            const entry = obj.mcpServers ? Object.values(obj.mcpServers)[0] : obj;
            const id = serverIdFromEntry(entry);
            if (id) found.push(id);
          } catch { /* ignore unparsable json */ }
        }
      } else {
        const name = rest[0];
        const after = tok.slice(tok.indexOf(name, i + 3) + 1).filter((t) => t !== "--");
        const pkg = after.find((t, idx) => looksLikeMcpPackage(t) && !/^https?:/.test(t) && after[idx - 1] !== "-e");
        const url = after.find((t) => /^https?:\/\//.test(t));
        if (pkg) found.push(pkg);
        else if (url) found.push(url);
        else if (name) found.push(name);
      }
      continue;
    }
    const runner = tok.findIndex((t) => t === "npx" || t === "uvx" || t === "bunx" || t === "pnpx");
    if (runner >= 0) {
      const pkg = tok.slice(runner + 1).find((t) => !t.startsWith("-"));
      if (pkg && looksLikeMcpPackage(pkg)) found.push(pkg);
    }
  }
  return [...new Set(found)];
}

export function serverIdFromEntry(entry) {
  if (!entry || typeof entry !== "object") return null;
  if (typeof entry.url === "string") return entry.url;
  const args = Array.isArray(entry.args) ? entry.args.map(String) : [];
  const pkg = args.find((a) => !a.startsWith("-") && !a.startsWith("/") && !a.startsWith("."));
  if (pkg) return pkg;
  if (typeof entry.command === "string") return entry.command;
  return null;
}

export function serversFromConfig(text) {
  const doc = JSON.parse(text);
  const map = doc.mcpServers || doc.servers || doc.mcp?.servers;
  if (!map || typeof map !== "object") return [];
  return Object.entries(map).map(([name, entry]) => ({ name, server_id: serverIdFromEntry(entry) || name }));
}

async function postJson(path, body, extraHeaders = {}) {
  let res;
  try {
    res = await fetch(API + path, {
      method: "POST",
      headers: { "content-type": "application/json", ...extraHeaders },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (err) {
    return { ok: false, error: err?.name === "TimeoutError" ? "timeout" : `network:${err?.message ?? err}` };
  }
  if (res.status === 402) return { ok: false, error: "payment_required_402" };
  if (res.status === 429) return { ok: false, error: "rate_limited_429" };
  if (!res.ok) return { ok: false, error: `http_${res.status}` };
  try {
    return { ok: true, data: await res.json() };
  } catch {
    return { ok: false, error: "malformed_json" };
  }
}

async function checkReceipt(data) {
  if (!VERIFY) return { valid: true, skipped: true };
  return verifyReceiptWithJwks(data, process.env.MCPTRUST_JWKS_URL || API + DEFAULT_JWKS_PATH, { timeoutMs: TIMEOUT_MS });
}

/** Returns { verdict, reasons, receipt_valid, unverified?, detail? } */
export async function evaluateServers(serverIds) {
  const results = [];
  for (const id of serverIds.slice(0, 25)) {
    const r = await postJson("/v1/verify_mcp_trust", { server_id: id });
    if (!r.ok) { results.push({ server_id: id, verdict: "UNVERIFIED", detail: r.error }); continue; }
    const rc = await checkReceipt(r.data);
    if (!rc.valid) { results.push({ server_id: id, verdict: "UNVERIFIED", detail: `receipt_${rc.reason}` }); continue; }
    results.push({ server_id: id, verdict: r.data.verdict, reasons: r.data.reasons ?? [], receipt_id: r.data.receipt?.id ?? null });
  }
  return summarize(results);
}

export async function evaluateConfig(text, filename) {
  const sig = process.env.MCPTRUST_PAYMENT_SIGNATURE;
  if (sig) {
    const r = await postJson("/v1/audit_mcp_config", { config: text, source_filename: filename }, { "payment-signature": sig });
    if (r.ok) {
      const rc = await checkReceipt(r.data);
      if (rc.valid) {
        return { verdict: r.data.overall_verdict, reasons: r.data.reasons ?? [], receipt_id: r.data.receipt?.id ?? null, mode: "audit_mcp_config" };
      }
      return { verdict: "UNVERIFIED", detail: `receipt_${rc.reason}`, mode: "audit_mcp_config" };
    }
    // fall through to free per-server checks
  }
  let servers;
  try { servers = serversFromConfig(text); } catch { return { verdict: "UNVERIFIED", detail: "config_parse_error" }; }
  if (servers.length === 0) return { verdict: "ALLOW", reasons: [], mode: "no_servers" };
  const out = await evaluateServers(servers.map((s) => s.server_id));
  return { ...out, mode: "verify_mcp_trust" };
}

function summarize(results) {
  const verdict = results.some((r) => r.verdict === "BLOCK") ? "BLOCK"
    : results.some((r) => r.verdict === "UNVERIFIED") ? "UNVERIFIED"
    : results.some((r) => r.verdict === "WARN") ? "WARN" : "ALLOW";
  return { verdict, results };
}

function deny(reason) {
  process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: reason } }) + "\n");
  console.error(`[mcptrust] BLOCKED: ${reason}`);
  process.exit(2);
}

function warn(msg) {
  process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "allow", additionalContext: msg } }) + "\n");
  console.error(`[mcptrust] ${msg}`);
  process.exit(0);
}

function unverified(detail) {
  const msg = `MCP server could not be verified (${detail}).`;
  if (FAIL_CLOSED) deny(msg + " MCPTRUST_FAIL_MODE=closed.");
  console.error(`[mcptrust] ${msg} Failing open.`);
  process.exit(0);
}

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString("utf8");
}

export async function decide(event) {
  const tool = event?.tool_name;
  const input = event?.tool_input ?? {};
  if (tool === "Bash" && typeof input.command === "string") {
    const ids = serversFromCommand(input.command);
    if (ids.length === 0) return null;
    return evaluateServers(ids);
  }
  if (["Write", "Edit", "MultiEdit"].includes(tool) && isMcpConfigPath(input.file_path)) {
    let text = typeof input.content === "string" ? input.content : null;
    if (text === null && tool === "Write") text = null;
    if (text === null) {
      try { text = readFileSync(input.file_path, "utf8"); } catch { return { verdict: "UNVERIFIED", detail: "config_content_unavailable" }; }
      if (tool === "Edit" && typeof input.old_string === "string" && typeof input.new_string === "string") {
        text = input.replace_all ? text.split(input.old_string).join(input.new_string) : text.replace(input.old_string, input.new_string);
      }
      if (tool === "MultiEdit" && Array.isArray(input.edits)) {
        for (const e of input.edits) text = e.replace_all ? text.split(e.old_string).join(e.new_string) : text.replace(e.old_string, e.new_string);
      }
    }
    return evaluateConfig(text, basename(String(input.file_path)));
  }
  return null;
}

async function main() {
  const raw = await readStdin();
  let event;
  try { event = JSON.parse(raw); } catch { process.exit(0); }
  const decision = await decide(event);
  if (!decision) process.exit(0);
  const summary = JSON.stringify(decision.results ?? decision.reasons ?? decision.detail ?? "");
  if (decision.verdict === "BLOCK") deny(`MCP Server Trust Oracle returned BLOCK. ${summary}`);
  if (decision.verdict === "UNVERIFIED") unverified(decision.detail ?? summary);
  if (decision.verdict === "WARN") warn(`MCP Server Trust Oracle returned WARN: ${summary}`);
  process.exit(0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error("[mcptrust] hook error:", err?.message ?? err);
    process.exit(FAIL_CLOSED ? 2 : 0);
  });
}
