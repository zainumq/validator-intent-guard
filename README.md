# Validator Intent Guard

Read-only pre-flight check for Bittensor validator `set_weights` intents.
Dashboards tell you what happened **after** weights were sent. This guard
decides **before** signing: `ALLOW`, `REQUIRE_HUMAN`, or `BLOCK`, with
machine-readable reasons and a receipt hash.

It holds no keys, signs nothing, broadcasts nothing, and makes no network
calls. Zero dependencies, Node.js >= 20.

**Live demo:** https://zainumq.github.io/validator-intent-guard/demo/ —
run the five scenarios in your browser, no install needed.

## The problem

A validator's weight vector decides emissions, and the intent behind it can
be manipulated before it ever runs:

- **Weight-copying** — copying another validator's weights instead of scoring
  miners independently.
- **Extreme concentration** — one miner receiving (almost) all weight, the
  exact shape an attacker asks for.
- **Self-weighting** — weight flowing to the validator's own or affiliated
  hotkeys.
- **Miner-to-validator attacks** — in December 2026 a miner repository was
  found attacking Score (SN44) validators, stealing secrets and demanding a
  weight of 1.0. The weak point is the validator trusting code or requests
  from the party being scored.

## How it works

Input is one JSON document: `{ policy, intent, context }`.

- `policy` — validator hotkey, affiliated hotkeys, thresholds
  (`maxConcentration` 0.9, `copySimilarityThreshold` 0.98,
  `suddenShiftThreshold` 0.5 L1, `newMinerLargeShare` 0.25,
  `newMinerMaxAgeDays` 7). Thresholds are policy, not constants.
- `intent` — `{ action: "set_weights", netuid, validatorHotkey,
  weights: [{ uid, hotkey, weight }], source, nonce, expiresAt }`.
- `context` — previous weight snapshot, peer validator weights, miner
  history (`ageDays` / `hasHistory`), seen nonces.

Output is a receipt:
`{ verdict, intentHash, reasons: [{ code, severity, message }], metrics,
readOnly: true, signed: false, broadcast: false }`.

Rules are deterministic (no ML): shape/total validation, concentration
(max share + HHI), self-weighting, cosine similarity vs peer validators,
L1 shift vs the previous snapshot, new-miner large share, external
provenance, secret-material refusal, nonce replay, expiry.

## Run it

```bash
node src/cli.js evaluate --input examples/01-normal-allow.json
echo $?   # 0 ALLOW, 2 REQUIRE_HUMAN, 3 BLOCK, 64 usage/input error
npm test
```

Library use:

```js
import { evaluateValidatorIntent } from "./src/validator-intent-guard.js";
const receipt = evaluateValidatorIntent({ policy, intent, context });
if (receipt.verdict !== "ALLOW") { /* stop, show reasons to the operator */ }
```

## The five scenarios

Sample data in `examples/` is synthetic and labelled as such.

| # | Scenario | Signal | Verdict |
|---|----------|--------|---------|
| 1 | Normal weights spread over established miners, small change | — | `ALLOW` |
| 2 | Proposed vector near-identical to a peer validator (cosine >= 0.98) | `WEIGHT_COPY_SUSPECT` | `REQUIRE_HUMAN` |
| 3 | One miner receives >= 90% of total weight | `WEIGHT_CONCENTRATION` | `BLOCK` |
| 4 | Weight assigned to the validator's own hotkey | `SELF_WEIGHTING` | `BLOCK` |
| 5 | Sudden shift to a brand-new miner, intent sourced externally (SN44 pattern) | `SUDDEN_SHIFT` + `NEW_MINER_LARGE_SHARE` + `EXTERNAL_PROVENANCE` | `BLOCK` |

## Disclosure

Built for the 2026 Bittensor Global Hackathon (Track 2, Tools). It reuses
the verdict/findings pattern of the author's earlier AgentQuest Intent
Guard; the Bittensor weight-intent rules, scenarios, and tests are new work
for this hackathon.
