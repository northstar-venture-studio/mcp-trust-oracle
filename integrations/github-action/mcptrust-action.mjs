#!/usr/bin/env node
// MCP Server Trust Oracle — GitHub Action runner (MIT, zero dependencies, Node 20).
// Audits MCP client config files in the workspace/PR: .mcp.json, mcp.json, claude_desktop_config.json, .cursor/mcp.json.
// Uses free per-server verify_mcp_trust (10/day/IP) unless an x402 PAYMENT-SIGNATURE is provided for
// audit_mcp_config ($0.02, paid-only, max 25 servers per config).
import { readFileSync, readdirSync, statSync, appendFileSync, existsSync } from "node:fs";
import { join, basename, relative } from "node:path";
import { pathToFileURL } from "node:url";
import { verifyReceiptWithJwks, DEFAULT_JWKS_PATH } from "./verify-receipt.mjs";

const env = process.env;
const API = (env.INPUT_API_URL || "https://mcptrust.northstarventurestudio.com").replace(/\/+$/, "");
const ROOT = env.GITHUB_WORKSPACE || process.cwd();
const FAIL_ON = (env.INPUT_FAIL_ON || "block").toLowerCase();
const FAIL_ON_UNVERIFIED = (env.INPUT_FAIL_ON_UNVERIFIED || "false") === "true";
const VERIFY = (env.INPUT_VERIFY_RECEIPTS || "true") !== "false";
const TIMEOUT_MS = Number(env.INPUT_TIMEOUT_MS || 10000);
const PAYMENT = env.INPUT_PAYMENT_SIGNATURE || "";
const JWKS = env.INPUT_JWKS_URL || API + DEFAULT_JWKS_PATH;
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", ".venv", "venv"]);

export function isMcpConfigFile(rel) {
  const norm = rel.replace(/\\/g, "/");
  const b = basename(norm);
  if (b === ".mcp.json" || b === "claude_desktop_config.json") return true;
  if (b === "mcp.json") return true;
  return false;
}

export function discover(root, dir = root, out = []) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    let st;
    try { st = statSync(p); } catch { continue; }
    if (st.isDirectory()) {
      if (!SKIP_DIRS.has(name)) discover(root, p, out);
    } else if (isMcpConfigFile(relative(root, p))) {
      out.push(p);
    }
  }
  return out;
}

export function serverIdFromEntry(entry, name) {
  if (!entry || typeof entry !== "object") return name;
  if (typeof entry.url === "string") return entry.url;
  const args = Array.isArray(entry.args) ? entry.args.map(String) : [];
  const pkg = args.find((a) => !a.startsWith("-") && !a.startsWith("/") && !a.startsWith("."));
  return pkg || (typeof entry.command === "string" ? entry.command : name);
}

export function parseServers(text) {
  const doc = JSON.parse(text);
  const map = doc.mcpServers || doc.servers || doc.mcp?.servers;
  if (!map || typeof map !== "object") throw new Error('no "mcpServers" or "servers" object');
  return Object.entries(map).map(([name, entry]) => ({ name, server_id: serverIdFromEntry(entry, name) }));
}

async function postJson(path, body, headers = {}) {
  let res;
  try {
    res = await fetch(API + path, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body), signal: AbortSignal.timeout(TIMEOUT_MS) });
  } catch (err) {
    return { ok: false, error: err?.name === "TimeoutError" ? "timeout" : `network:${err?.message ?? err}` };
  }
  if (!res.ok) return { ok: false, error: `http_${res.status}`, status: res.status };
  try { return { ok: true, data: await res.json() }; } catch { return { ok: false, error: "malformed_json" }; }
}

async function receiptOk(data) {
  if (!VERIFY) return { valid: true };
  return verifyReceiptWithJwks(data, JWKS, { timeoutMs: TIMEOUT_MS });
}

export async function auditFile(path) {
  const rel = relative(ROOT, path);
  const text = readFileSync(path, "utf8");
  const rows = [];
  let servers;
  try { servers = parseServers(text); } catch (err) { return { file: rel, rows, errors: [`parse_error:${err.message}`], invalid_receipts: 0 }; }
  const errors = [];
  let invalid = 0;

  if (PAYMENT && servers.length <= 25) {
    const r = await postJson("/v1/audit_mcp_config", { config: text, source_filename: basename(path) }, { "payment-signature": PAYMENT });
    if (r.ok) {
      const rc = await receiptOk(r.data);
      if (!rc.valid) invalid++;
      for (const s of r.data.servers ?? []) rows.push({ file: rel, name: s.name, server_id: s.inferred_server_id, verdict: rc.valid ? s.verdict : "UNVERIFIED", receipt_id: r.data.receipt?.id ?? null });
      return { file: rel, rows, errors, invalid_receipts: invalid, mode: "audit_mcp_config", overall: r.data.overall_verdict };
    }
    errors.push(`audit_mcp_config:${r.error}; fell back to verify_mcp_trust`);
  } else if (PAYMENT && servers.length > 25) {
    errors.push(`${servers.length} servers exceeds audit_mcp_config max 25; fell back to verify_mcp_trust`);
  }

  for (const s of servers) {
    const r = await postJson("/v1/verify_mcp_trust", { server_id: s.server_id });
    if (!r.ok) { rows.push({ file: rel, name: s.name, server_id: s.server_id, verdict: "UNVERIFIED", detail: r.error }); continue; }
    const rc = await receiptOk(r.data);
    if (!rc.valid) { invalid++; rows.push({ file: rel, name: s.name, server_id: s.server_id, verdict: "UNVERIFIED", detail: `receipt_${rc.reason}` }); continue; }
    rows.push({ file: rel, name: s.name, server_id: s.server_id, verdict: r.data.verdict, receipt_id: r.data.receipt?.id ?? null, reasons: r.data.reasons ?? [] });
  }
  return { file: rel, rows, errors, invalid_receipts: invalid, mode: "verify_mcp_trust" };
}

function setOutput(k, v) {
  if (env.GITHUB_OUTPUT) appendFileSync(env.GITHUB_OUTPUT, `${k}=${v}\n`);
}

async function main() {
  const listed = (env.INPUT_CONFIGS || "").split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
  const files = listed.length ? listed.map((f) => join(ROOT, f)).filter((f) => existsSync(f)) : discover(ROOT);
  const all = [];
  const errors = [];
  let invalid = 0;
  for (const f of files) {
    const r = await auditFile(f);
    all.push(...r.rows);
    errors.push(...r.errors.map((e) => `${r.file}: ${e}`));
    invalid += r.invalid_receipts;
  }
  const block = all.filter((r) => r.verdict === "BLOCK").length;
  const warn = all.filter((r) => r.verdict === "WARN").length;
  const unverified = all.filter((r) => r.verdict === "UNVERIFIED").length;
  console.log(`MCP Server Trust Oracle: ${files.length} config file(s), ${all.length} server(s)`);
  for (const r of all) console.log(`- [${r.verdict}] ${r.file} :: ${r.name} (${r.server_id})${r.receipt_id ? " receipt=" + r.receipt_id : ""}${r.detail ? " " + r.detail : ""}`);
  for (const e of errors) console.log(`::warning::${e}`);
  console.log("Package-level pre-install checks: DepShield Oracle — https://depshield.northstarventurestudio.com/llms.txt");
  setOutput("block", block);
  setOutput("warn", warn);
  setOutput("unverified", unverified);
  setOutput("errors", errors.length);
  setOutput("invalid_receipts", invalid);
  const fail = (FAIL_ON === "block" && block > 0) || (FAIL_ON === "warn" && (block > 0 || warn > 0)) || (FAIL_ON_UNVERIFIED && unverified > 0) || invalid > 0;
  if (fail) { console.log("::error::MCP Server Trust Oracle check failed"); process.exit(1); }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => { console.error("mcptrust action error:", err?.message ?? err); process.exit(1); });
}
