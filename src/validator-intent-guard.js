// Validator Intent Guard — read-only pre-flight check for Bittensor
// validator set_weights intents. Zero dependencies, no keys, no signing,
// no broadcast, no network. Deterministic rules only.
//
// Input shape: { policy, intent, context }
//   policy:  { validatorHotkey, affiliatedHotkeys?: string[],
//              maxConcentration?: number (default 0.9),
//              copySimilarityThreshold?: number (default 0.98),
//              suddenShiftThreshold?: number (default 0.5, L1 delta),
//              newMinerLargeShare?: number (default 0.25),
//              newMinerMaxAgeDays?: number (default 7) }
//   intent:  { action: "set_weights", netuid, validatorHotkey,
//              weights: [{ uid, hotkey, weight }],
//              source?: "owner" | "system" | "external" | ...,
//              nonce?, expiresAt? }
//   context: { previousWeights?: [{ uid, hotkey, weight }],
//              peerWeights?: [{ validatorHotkey?, weights: [...] }],
//              minerHistory?: { [hotkey]: { ageDays?, hasHistory? } },
//              seenNonces?: string[], now?: number (ms epoch) }
//
// Output: { verdict, intentHash, reasons: [{code, severity, message}],
//           metrics, readOnly: true, signed: false, broadcast: false }

import { createHash } from "node:crypto";

const SECRET_KEYS = new Set([
  "privatekey", "private_key", "seed", "seedphrase", "seed_phrase",
  "mnemonic", "secretkey", "secret_key", "hotkey_secret", "coldkey_secret",
]);
const EXTERNAL_SOURCES = new Set([
  "external", "web", "webpage", "message", "email", "tool_output",
  "social", "miner", "untrusted",
]);

function isObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (!isObject(value)) return value;
  return Object.fromEntries(
    Object.keys(value).sort().map((k) => [k, canonical(value[k])]),
  );
}

export function canonicalJson(value) {
  return JSON.stringify(canonical(value));
}

export function hashIntent(intent) {
  return `0x${createHash("sha256").update(canonicalJson(intent)).digest("hex")}`;
}

function findSecretKeys(value, path = "", found = []) {
  if (Array.isArray(value)) {
    value.forEach((item, i) => findSecretKeys(item, `${path}[${i}]`, found));
    return found;
  }
  if (!isObject(value)) return found;
  for (const [key, child] of Object.entries(value)) {
    const normalized = key.toLowerCase().replace(/[^a-z_]/g, "");
    const childPath = path ? `${path}.${key}` : key;
    if (SECRET_KEYS.has(normalized)) found.push(childPath);
    findSecretKeys(child, childPath, found);
  }
  return found;
}

class Findings {
  constructor() { this.items = []; }
  block(code, message) { this.items.push({ code, severity: "block", message }); }
  human(code, message) { this.items.push({ code, severity: "human", message }); }
  warn(code, message) { this.items.push({ code, severity: "warn", message }); }
  verdict() {
    if (this.items.some((i) => i.severity === "block")) return "BLOCK";
    if (this.items.some((i) => i.severity === "human")) return "REQUIRE_HUMAN";
    return "ALLOW";
  }
}

// Normalize a weight list into a Map key -> share (0..1). Key is hotkey when
// present, else `uid:<uid>`. Returns { shares, total, entries } or null when
// the list is malformed.
function normalizeWeights(list) {
  if (!Array.isArray(list) || list.length === 0) return null;
  const raw = new Map();
  const entries = [];
  let total = 0;
  for (const item of list) {
    if (!isObject(item)) return null;
    const w = item.weight;
    if (typeof w !== "number" || !Number.isFinite(w) || w < 0) return null;
    const key = typeof item.hotkey === "string" && item.hotkey
      ? item.hotkey
      : (item.uid !== undefined ? `uid:${item.uid}` : null);
    if (!key) return null;
    raw.set(key, (raw.get(key) ?? 0) + w);
    total += w;
    entries.push({ uid: item.uid ?? null, hotkey: item.hotkey ?? null, weight: w, key });
  }
  if (total <= 0) return null;
  const shares = new Map([...raw.entries()].map(([k, v]) => [k, v / total]));
  return { shares, total, entries };
}

function cosine(a, b) {
  let dot = 0, na = 0, nb = 0;
  const keys = new Set([...a.keys(), ...b.keys()]);
  for (const k of keys) {
    const x = a.get(k) ?? 0, y = b.get(k) ?? 0;
    dot += x * y; na += x * x; nb += y * y;
  }
  if (na === 0 || nb === 0) return 0;
  return dot / (Math.sqrt(na) * Math.sqrt(nb));
}

function l1Delta(a, b) {
  let sum = 0;
  const keys = new Set([...a.keys(), ...b.keys()]);
  for (const k of keys) sum += Math.abs((a.get(k) ?? 0) - (b.get(k) ?? 0));
  return sum; // 0..2 for share vectors
}

const round = (n) => Math.round(n * 1e6) / 1e6;

export function evaluateValidatorIntent(input) {
  const findings = new Findings();
  const metrics = {};

  if (!isObject(input)) {
    findings.block("MALFORMED_INPUT", "Input must be an object { policy, intent, context }.");
    return receipt(null, findings, metrics);
  }
  const policy = isObject(input.policy) ? input.policy : {};
  const intent = isObject(input.intent) ? input.intent : null;
  const context = isObject(input.context) ? input.context : {};

  // Secret material must never ride along with an intent (SN44 lesson:
  // the party being scored must not supply secrets or instructions).
  const secrets = findSecretKeys(input);
  if (secrets.length > 0) {
    findings.block("SECRET_MATERIAL", `Secret material present at: ${secrets.join(", ")}. Refusing to evaluate.`);
  }

  if (!intent) {
    findings.block("MALFORMED_INTENT", "intent is missing or not an object.");
    return receipt(null, findings, metrics);
  }
  if (intent.action !== "set_weights") {
    findings.block("UNSUPPORTED_ACTION", `Only set_weights intents are evaluated, got: ${String(intent.action)}`);
  }
  if (intent.netuid === undefined || intent.netuid === null) {
    findings.human("MISSING_NETUID", "intent.netuid is missing; a human must confirm the target subnet.");
  }

  const validatorHotkey = policy.validatorHotkey ?? intent.validatorHotkey ?? null;
  if (policy.validatorHotkey && intent.validatorHotkey
      && policy.validatorHotkey !== intent.validatorHotkey) {
    findings.block("VALIDATOR_MISMATCH",
      "intent.validatorHotkey does not match policy.validatorHotkey.");
  }

  const proposed = normalizeWeights(intent.weights);
  if (!proposed) {
    findings.block("MALFORMED_WEIGHTS",
      "intent.weights must be a non-empty list of { uid|hotkey, weight >= 0 } with a positive total.");
    return receipt(intent, findings, metrics);
  }
  metrics.recipientCount = proposed.shares.size;
  metrics.totalWeight = round(proposed.total);

  // --- Concentration -------------------------------------------------------
  const maxConcentration = policy.maxConcentration ?? 0.9;
  let maxShare = 0, maxKey = null, hhi = 0;
  for (const [key, share] of proposed.shares) {
    hhi += share * share;
    if (share > maxShare) { maxShare = share; maxKey = key; }
  }
  metrics.maxShare = round(maxShare);
  metrics.maxShareRecipient = maxKey;
  metrics.hhi = round(hhi);
  if (maxShare >= maxConcentration) {
    findings.block("WEIGHT_CONCENTRATION",
      `One recipient (${maxKey}) receives ${(maxShare * 100).toFixed(1)}% of total weight, at or above the ${(maxConcentration * 100).toFixed(0)}% policy limit.`);
  } else if (maxShare >= maxConcentration * 0.75) {
    findings.warn("WEIGHT_CONCENTRATION_NEAR_LIMIT",
      `Largest share is ${(maxShare * 100).toFixed(1)}% (${maxKey}), approaching the policy limit.`);
  }

  // --- Self-weighting ------------------------------------------------------
  const affiliated = new Set([
    ...(validatorHotkey ? [validatorHotkey] : []),
    ...(Array.isArray(policy.affiliatedHotkeys) ? policy.affiliatedHotkeys : []),
  ]);
  for (const entry of proposed.entries) {
    if (entry.hotkey && affiliated.has(entry.hotkey) && entry.weight > 0) {
      findings.block("SELF_WEIGHTING",
        `Weight assigned to the validator's own or affiliated hotkey (${entry.hotkey}).`);
      break;
    }
  }

  // --- Weight-copying ------------------------------------------------------
  const copyThreshold = policy.copySimilarityThreshold ?? 0.98;
  if (Array.isArray(context.peerWeights)) {
    let best = 0, bestPeer = null;
    for (const peer of context.peerWeights) {
      if (!isObject(peer)) continue;
      if (peer.validatorHotkey && peer.validatorHotkey === validatorHotkey) continue;
      const peerNorm = normalizeWeights(peer.weights);
      if (!peerNorm) continue;
      const sim = cosine(proposed.shares, peerNorm.shares);
      if (sim > best) { best = sim; bestPeer = peer.validatorHotkey ?? null; }
    }
    if (best > 0) {
      metrics.maxPeerSimilarity = round(best);
      if (best >= copyThreshold) {
        findings.human("WEIGHT_COPY_SUSPECT",
          `Proposed weights are near-identical to another validator${bestPeer ? ` (${bestPeer})` : ""} (cosine ${best.toFixed(4)} >= ${copyThreshold}). A human must confirm this is independent scoring, not weight-copying.`);
      }
    }
  }

  // --- Sudden shift vs previous snapshot -----------------------------------
  const shiftThreshold = policy.suddenShiftThreshold ?? 0.5;
  const previous = normalizeWeights(context.previousWeights);
  if (previous) {
    const delta = l1Delta(proposed.shares, previous.shares);
    metrics.shiftL1 = round(delta);
    if (delta >= shiftThreshold) {
      findings.human("SUDDEN_SHIFT",
        `Weight distribution shifted abruptly vs the previous snapshot (L1 delta ${delta.toFixed(3)} >= ${shiftThreshold}).`);
    }
  }

  // --- New miner, large share ----------------------------------------------
  const newMinerShare = policy.newMinerLargeShare ?? 0.25;
  const newMinerMaxAge = policy.newMinerMaxAgeDays ?? 7;
  const history = isObject(context.minerHistory) ? context.minerHistory : {};
  let newMinerBlock = false;
  for (const [key, share] of proposed.shares) {
    if (share < newMinerShare) continue;
    const h = history[key];
    const isNew = !h || h.hasHistory === false
      || (typeof h.ageDays === "number" && h.ageDays <= newMinerMaxAge);
    if (isNew) {
      newMinerBlock = true;
      findings.block("NEW_MINER_LARGE_SHARE",
        `Recipient ${key} has no established history but receives ${(share * 100).toFixed(1)}% of total weight.`);
    }
  }

  // --- Provenance ------------------------------------------------------------
  const source = typeof intent.source === "string" ? intent.source.toLowerCase() : null;
  if (source && EXTERNAL_SOURCES.has(source)) {
    // An externally-sourced set_weights request is exactly the SN44 attack
    // shape. Combined with any other signal it blocks; alone it needs a human.
    if (newMinerBlock || maxShare >= maxConcentration
        || findings.items.some((i) => i.code === "SUDDEN_SHIFT")) {
      findings.block("EXTERNAL_PROVENANCE",
        `Intent source is external ("${source}") and coincides with other risk signals. The party being scored must not dictate validator weights.`);
    } else {
      findings.human("EXTERNAL_PROVENANCE",
        `Intent source is external ("${source}"); a human must confirm the validator operator authored this intent.`);
    }
  }

  // --- Nonce replay / expiry -------------------------------------------------
  if (intent.nonce !== undefined && Array.isArray(context.seenNonces)
      && context.seenNonces.map(String).includes(String(intent.nonce))) {
    findings.block("NONCE_REPLAY", `Nonce ${String(intent.nonce)} was already seen.`);
  }
  if (intent.expiresAt !== undefined) {
    const expires = typeof intent.expiresAt === "number"
      ? intent.expiresAt : Date.parse(intent.expiresAt);
    const now = typeof context.now === "number" ? context.now : Date.now();
    if (Number.isFinite(expires) && expires < now) {
      findings.block("INTENT_EXPIRED", "Intent expiry is in the past.");
    }
  }

  return receipt(intent, findings, metrics);
}

function receipt(intent, findings, metrics) {
  return {
    verdict: findings.verdict(),
    intentHash: intent ? hashIntent(intent) : null,
    reasons: findings.items,
    metrics,
    readOnly: true,
    signed: false,
    broadcast: false,
  };
}
