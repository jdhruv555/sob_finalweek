# Approach

This analyzer is built around one practical idea: **chain analysis is mostly pattern language, not mathematical certainty**.  
So instead of pretending every label is ground truth, the system tries to produce useful, explainable signals that are reproducible and easy to audit.

I treated each transaction like a short story:
- who likely controls inputs,
- where value likely goes,
- whether behavior looks ordinary or operational,
- and how much confidence we should place in that interpretation.

---

## Heuristics Implemented

Below is the exact reasoning style used for each heuristic: what it tries to detect, how it is computed, how confident I am, and where it can fail.

### 1) Common Input Ownership Heuristic (`cioh`)

**What it detects**  
Multiple inputs in one spend often implies one controlling wallet.

**How it is computed**  
For non-coinbase transactions:
- `detected = true` when input count is greater than 1.

**Confidence model**  
`medium` baseline.  
This is a foundational chain-analysis assumption, but not universally true.

**Limitations**  
- CoinJoin and collaborative spending break the assumption.
- Shared custody flows can produce false positives.
- Multi-party protocols can intentionally mimic single-owner behavior.

---

### 2) Change Detection (`change_detection`) — mandatory

**What it detects**  
The most likely change output in a transaction.

**How it is computed**  
I use a ranked decision process:
1. **Script type match** with dominant known input script type (highest trust).
2. **Output ordering fallback** (wallets frequently place payment/change predictably).
3. **Value-based fallback** when evidence is weak.

The result object includes:
- `likely_change_index`
- `method`
- `confidence`

**Confidence model**  
- `high` -> script-type evidence exists and is clear  
- `medium` -> ordering/value inference only  
- `low` -> ambiguous or weak signal

**Limitations**  
- Wallet implementations differ widely.
- Some wallets randomize output order on purpose.
- Missing prevout context reduces reliability.

---

### 3) Address Reuse (`address_reuse`)

**What it detects**  
Output script reuse that weakens privacy linkage.

**How it is computed**  
Two detection modes:
- `intra_tx`: output script appears in known input prevouts of same transaction.
- `intra_block`: output script appears earlier in the same block.

**Confidence model**  
`high` when exact script bytes repeat.

**Limitations**  
- "Script reuse" is not always equivalent to "address reuse."
- Semantically similar ownership can appear via different scripts.

---

### 4) CoinJoin Detection (`coinjoin`)

**What it detects**  
Mixing-like structure with symmetric output behavior.

**How it is computed**  
`detected = true` when all are true:
- many inputs (>= 5),
- many outputs (>= 5),
- repeated equal-value outputs (count >= 3 for at least one value).

**Confidence model**  
`medium_high` when equal-output symmetry is strong.

**Limitations**  
- Exchange batching can look similar.
- Coordinated payroll/payout systems can mimic this shape.

---

### 5) Consolidation Detection (`consolidation`)

**What it detects**  
UTXO housekeeping behavior: many small UTXOs merged into few outputs.

**How it is computed**  
For non-coinbase spends:
- many inputs (>= 5),
- few outputs (<= 2).

**Confidence model**  
`medium_high` for classic input-heavy patterns.

**Limitations**  
- Could be manual wallet sweeping.
- Could overlap with migration between wallets/accounts.

---

### 6) Self-Transfer Detection (`self_transfer`)

**What it detects**  
Likely "funds stayed with same entity" transactions.

**How it is computed**  
Detect when:
- known input script profile is dominant,
- non-OP_RETURN outputs match that profile,
- output count is compact,
- and transaction is not already classified as CoinJoin.

**Confidence model**  
`medium`.

**Limitations**  
- Wallets using mixed script policies reduce detectability.
- Some payment flows coincidentally look internal.

---

### 7) OP_RETURN Analysis (`op_return`)

**What it detects**  
Data-carrying outputs used for metadata anchoring.

**How it is computed**  
- script begins with `0x6a` (OP_RETURN),
- record output index positions for downstream inspection.

**Confidence model**  
`high` for presence detection.

**Limitations**  
- Current version flags presence but does not deeply decode protocol families.

---

### 8) Round Number Payment (`round_number_payment`)

**What it detects**  
Outputs that look human-entered or invoice-round (for example exact 0.1 BTC).

**How it is computed**  
Output amount in satoshis divisible by:
- `100_000_000` (1 BTC),
- `10_000_000` (0.1 BTC),
- `1_000_000` (0.01 BTC).

**Confidence model**  
`low_medium`: useful as supporting evidence, not a standalone classifier.

**Limitations**  
- Bots and services also emit round values.
- Many real human payments are not round at all.

---

## Classification Strategy

Classification is intentionally conservative and explainable:

- `coinjoin` when CoinJoin signal is true.
- `consolidation` when consolidation signal dominates.
- `self_transfer` when internal-transfer pattern is stronger than alternatives.
- `batch_payment` when one tx likely pays many recipients.
- `simple_payment` for common non-coinbase payment shape.
- `unknown` when confidence is insufficient.

In other words: **"be useful first, be dramatic never."**

---

## Architecture Overview

### Runtime and entry points

- `cli.sh` -> `sherlock_cli.py`
- `web.sh` -> `sherlock_web.py`
- Python standard library only (no dependency friction in grading environments).

### Dataflow (CLI)

1. Read `blk*.dat` framing records.
2. Parse block header and transactions (including segwit-aware tx parsing).
3. Decode script templates into canonical script types.
4. Build an in-file prevout index from seen outputs.
5. Apply heuristics per transaction.
6. Compute block-level and file-level aggregates:
   - script distribution
   - fee-rate summary
   - flagged transaction counts
7. Emit:
   - deterministic JSON (`out/<blk>.json`)
   - deterministic Markdown (`out/<blk>.md`)

### Dataflow (Web)

1. Discover generated `out/*.json`.
2. Serve analysis endpoints (`/api/files`, `/api/report`, `/api/health`).
3. Render interactive review UI focused on:
   - block summary
   - heuristic chips
   - transaction filtering
   - click-to-inspect transaction detail payloads

---

## Confidence Philosophy

I avoided a fake "single numeric score" because it suggests a precision we do not actually have.  
Instead, confidence is attached to **specific heuristics** (especially change detection), where the evidence can be explained directly.

My practical interpretation:
- **High** -> direct structural evidence
- **Medium** -> plausible but assumption-heavy
- **Low** -> weak or fallback-based inference

This keeps outputs honest and easier to defend in manual review.

---

## Trade-offs and Design Decisions

### 1) Determinism over hyper-complex modeling
The grader and reproducibility checks reward stable outputs.  
I favored deterministic heuristics over stochastic or externally enriched methods.

### 2) Explainability over black-box sophistication
A reviewer should be able to inspect a JSON row and understand *why* it was flagged.  
That is why each heuristic output is explicit and structured.

### 3) In-file prevout reconstruction over full-chain indexing
Using local in-file references gives meaningful context without requiring a full node/indexer stack.

### 4) Operational simplicity
No external APIs, no chain lookups, no signature validation, no side effects.  
This makes local grading predictable and robust.

### 5) Report readability for humans
Markdown output is not just a dump: it includes per-block findings, heuristic counts, and notable transaction sections so the story of the block is visible quickly.

---

## Known Gaps / Future Improvements

If this were extended beyond the challenge:
- Add peeling-chain linking across blocks (not just intra-file patterns).
- Add OP_RETURN protocol family detection (Omni, OpenTimestamps fingerprints, etc.).
- Calibrate heuristic thresholds by wallet era and script-type adoption over time.
- Introduce uncertainty annotations per classification, not just per heuristic.

---

## References

- [BIP 34 - Block v2, Height in Coinbase](https://github.com/bitcoin/bips/blob/master/bip-0034.mediawiki)
- [BIP 141 - Segregated Witness (Consensus layer)](https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki)
- [Bitcoin Developer Reference - Transaction structure](https://developer.bitcoin.org/reference/transactions.html)
- [Mastering Bitcoin (Andreas M. Antonopoulos)](https://github.com/bitcoinbook/bitcoinbook)
