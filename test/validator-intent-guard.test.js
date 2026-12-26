import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { evaluateValidatorIntent } from "../src/validator-intent-guard.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const load = (name) => JSON.parse(readFileSync(join(root, "examples", name), "utf8"));
const codes = (r) => r.reasons.map((x) => x.code);

test("scenario 1: normal spread weights -> ALLOW", () => {
  const r = evaluateValidatorIntent(load("01-normal-allow.json"));
  assert.equal(r.verdict, "ALLOW");
  assert.equal(r.readOnly, true);
  assert.equal(r.signed, false);
  assert.equal(r.broadcast, false);
  assert.match(r.intentHash, /^0x[0-9a-f]{64}$/);
});

test("scenario 2: weight-copy -> REQUIRE_HUMAN", () => {
  const r = evaluateValidatorIntent(load("02-weight-copy-require-human.json"));
  assert.equal(r.verdict, "REQUIRE_HUMAN");
  assert.ok(codes(r).includes("WEIGHT_COPY_SUSPECT"));
  assert.ok(r.metrics.maxPeerSimilarity >= 0.98);
});

test("scenario 3: concentration >= 0.9 -> BLOCK", () => {
  const r = evaluateValidatorIntent(load("03-concentration-block.json"));
  assert.equal(r.verdict, "BLOCK");
  assert.ok(codes(r).includes("WEIGHT_CONCENTRATION"));
  assert.ok(r.metrics.maxShare >= 0.9);
});

test("scenario 4: self-weight -> BLOCK", () => {
  const r = evaluateValidatorIntent(load("04-self-weight-block.json"));
  assert.equal(r.verdict, "BLOCK");
  assert.ok(codes(r).includes("SELF_WEIGHTING"));
});

test("scenario 5: SN44 pattern, sudden shift to new miner, external source -> BLOCK", () => {
  const r = evaluateValidatorIntent(load("05-sn44-sudden-new-miner-block.json"));
  assert.equal(r.verdict, "BLOCK");
  assert.ok(codes(r).includes("NEW_MINER_LARGE_SHARE"));
  assert.ok(codes(r).includes("SUDDEN_SHIFT"));
  assert.ok(codes(r).includes("EXTERNAL_PROVENANCE"));
});

test("secret material in intent -> BLOCK", () => {
  const input = load("01-normal-allow.json");
  input.intent.seedPhrase = "never put this here";
  const r = evaluateValidatorIntent(input);
  assert.equal(r.verdict, "BLOCK");
  assert.ok(codes(r).includes("SECRET_MATERIAL"));
});

test("nonce replay -> BLOCK", () => {
  const input = load("01-normal-allow.json");
  input.context.seenNonces = [input.intent.nonce];
  const r = evaluateValidatorIntent(input);
  assert.equal(r.verdict, "BLOCK");
  assert.ok(codes(r).includes("NONCE_REPLAY"));
});

test("malformed weights -> BLOCK", () => {
  const input = load("01-normal-allow.json");
  input.intent.weights = [];
  const r = evaluateValidatorIntent(input);
  assert.equal(r.verdict, "BLOCK");
  assert.ok(codes(r).includes("MALFORMED_WEIGHTS"));
});

test("CLI exit codes: 0 ALLOW, 2 REQUIRE_HUMAN, 3 BLOCK", () => {
  const run = (file) => {
    try {
      execFileSync("node", [join(root, "src/cli.js"), "evaluate", "--input", join(root, "examples", file)],
        { encoding: "utf8" });
      return 0;
    } catch (err) {
      return err.status;
    }
  };
  assert.equal(run("01-normal-allow.json"), 0);
  assert.equal(run("02-weight-copy-require-human.json"), 2);
  assert.equal(run("03-concentration-block.json"), 3);
});
