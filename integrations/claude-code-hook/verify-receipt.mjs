#!/usr/bin/env node
// MCP Server Trust Oracle — Ed25519 receipt verification helper (MIT, zero dependencies, Node >= 18.4).
// Verifies verify_mcp_trust / audit_mcp_config receipts against /.well-known/mcptrust-jwks.json.
// Canonical payload matches @northstar/mcp-trust-engine canonicalizeSignedResult:
//   canonicalJson({ ...resultWithoutReceipt, receipt: { id, kid, alg, verify_key_url, related_oracles } })
//
// CLI: node verify-receipt.mjs <result.json | -> [jwks.json | https://.../.well-known/mcptrust-jwks.json]
// exit 0 = valid, 1 = invalid/unverifiable, 2 = usage/input error.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export const EXPECTED_KID = "mcptrust-ed25519-2026-12";
export const DEFAULT_JWKS_PATH = "/.well-known/mcptrust-jwks.json";

export function base64UrlToBytes(s) {
  const cleaned = String(s).replace(/-/g, "+").replace(/_/g, "/").replace(/[^A-Za-z0-9+/=]/g, "");
  const padded = cleaned + "=".repeat((4 - (cleaned.length % 4)) % 4);
  return new Uint8Array(Buffer.from(padded, "base64"));
}

function stableSortValue(value) {
  if (Array.isArray(value)) return value.map(stableSortValue);
  if (value !== null && typeof value === "object") {
    const sorted = {};
    for (const k of Object.keys(value).sort()) if (value[k] !== undefined) sorted[k] = stableSortValue(value[k]);
    return sorted;
  }
  return value;
}

export function canonicalSignedResult(result) {
  const { receipt, ...rest } = result;
  return JSON.stringify(stableSortValue({
    ...rest,
    receipt: {
      id: receipt.id,
      kid: receipt.kid,
      alg: receipt.alg,
      verify_key_url: receipt.verify_key_url,
      related_oracles: receipt.related_oracles,
    },
  }));
}

async function loadJwks(jwksOrUrl, timeoutMs) {
  if (jwksOrUrl && typeof jwksOrUrl === "object") return jwksOrUrl;
  const src = String(jwksOrUrl || "");
  if (!src) throw new Error("no JWKS source");
  if (/^https?:\/\//.test(src)) {
    const res = await fetch(src, { signal: AbortSignal.timeout(timeoutMs) });
    if (!res.ok) throw new Error(`JWKS HTTP ${res.status}`);
    return await res.json();
  }
  return JSON.parse(readFileSync(src, "utf8"));
}

/**
 * @returns {Promise<{ valid: boolean, reason?: string, kid?: string }>}
 */
export async function verifyReceiptWithJwks(result, jwksOrUrl, opts = {}) {
  const timeoutMs = opts.timeoutMs ?? 5000;
  const expectedKid = opts.expectedKid ?? EXPECTED_KID;
  try {
    const receipt = result?.receipt;
    if (!receipt?.sig || receipt.alg !== "Ed25519") return { valid: false, reason: "missing_receipt" };
    if (expectedKid && receipt.kid !== expectedKid) return { valid: false, reason: `unexpected_kid:${receipt.kid}`, kid: receipt.kid };
    const jwks = await loadJwks(jwksOrUrl || receipt.verify_key_url, timeoutMs);
    const keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
    const jwk = keys.find((k) => k.kid === receipt.kid) || (keys.length === 1 && !keys[0].kid ? keys[0] : null);
    if (!jwk) return { valid: false, reason: "kid_not_in_jwks", kid: receipt.kid };
    if (jwk.d) return { valid: false, reason: "jwks_contains_private_key" };
    const key = await crypto.subtle.importKey("jwk", { kty: jwk.kty, crv: jwk.crv, x: jwk.x }, { name: "Ed25519" }, false, ["verify"]);
    const ok = await crypto.subtle.verify({ name: "Ed25519" }, key, base64UrlToBytes(receipt.sig), new TextEncoder().encode(canonicalSignedResult(result)));
    return ok ? { valid: true, kid: receipt.kid } : { valid: false, reason: "bad_signature", kid: receipt.kid };
  } catch (err) {
    return { valid: false, reason: `verify_error:${err?.message ?? err}` };
  }
}

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString("utf8");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [src, jwks] = process.argv.slice(2);
  if (!src) {
    console.error("usage: node verify-receipt.mjs <result.json | -> [jwks]");
    process.exit(2);
  }
  let result;
  try {
    result = JSON.parse(src === "-" ? await readStdin() : readFileSync(src, "utf8"));
  } catch (err) {
    console.error("input error:", err.message);
    process.exit(2);
  }
  const v = await verifyReceiptWithJwks(result, jwks);
  console.log(JSON.stringify(v));
  process.exit(v.valid ? 0 : 1);
}
