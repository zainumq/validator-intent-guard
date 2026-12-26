#!/usr/bin/env node
// CLI: validator-intent-guard evaluate --input intent.json
// Exit codes: 0 ALLOW, 2 REQUIRE_HUMAN, 3 BLOCK, 64 usage/input error.
import { readFileSync } from "node:fs";
import { evaluateValidatorIntent } from "./validator-intent-guard.js";

const EXIT = { ALLOW: 0, REQUIRE_HUMAN: 2, BLOCK: 3 };

function usage() {
  console.error("Usage: validator-intent-guard evaluate --input <intent.json>");
  console.error("       validator-intent-guard evaluate --input -   (read stdin)");
  process.exit(64);
}

const args = process.argv.slice(2);
if (args[0] !== "evaluate") usage();
const inputFlag = args.indexOf("--input");
if (inputFlag === -1 || !args[inputFlag + 1]) usage();
const inputPath = args[inputFlag + 1];

let raw;
try {
  raw = inputPath === "-" ? readFileSync(0, "utf8") : readFileSync(inputPath, "utf8");
} catch (err) {
  console.error(`Cannot read input: ${err.message}`);
  process.exit(64);
}

let input;
try {
  input = JSON.parse(raw);
} catch (err) {
  console.error(`Input is not valid JSON: ${err.message}`);
  process.exit(64);
}

const result = evaluateValidatorIntent(input);
console.log(JSON.stringify(result, null, 2));
process.exit(EXIT[result.verdict] ?? 64);
