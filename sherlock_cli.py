#!/usr/bin/env python3
import hashlib
import json
import math
import os
import statistics
import struct
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple


HEURISTICS_APPLIED = [
    "cioh",
    "change_detection",
    "address_reuse",
    "coinjoin",
    "consolidation",
    "self_transfer",
    "op_return",
    "round_number_payment",
]

SCRIPT_TYPES = ["p2wpkh", "p2tr", "p2sh", "p2pkh", "p2wsh", "op_return", "unknown"]


def error_json(code: str, message: str) -> int:
    payload = {"ok": False, "error": {"code": code, "message": message}}
    print(json.dumps(payload, separators=(",", ":")))
    return 1


class ParseError(Exception):
    pass


class ByteReader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def read(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise ParseError("Unexpected EOF")
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def read_u32(self) -> int:
        return struct.unpack("<I", self.read(4))[0]

    def read_u64(self) -> int:
        return struct.unpack("<Q", self.read(8))[0]

    def read_varint(self) -> int:
        first = self.read(1)[0]
        if first < 0xFD:
            return first
        if first == 0xFD:
            return struct.unpack("<H", self.read(2))[0]
        if first == 0xFE:
            return struct.unpack("<I", self.read(4))[0]
        return struct.unpack("<Q", self.read(8))[0]


def encode_varint(value: int) -> bytes:
    if value < 0xFD:
        return bytes([value])
    if value <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", value)
    if value <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", value)
    return b"\xff" + struct.pack("<Q", value)


def dhash(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def classify_script(script: bytes) -> str:
    if not script:
        return "unknown"
    if script[0] == 0x6A:
        return "op_return"
    if len(script) == 25 and script[:3] == b"\x76\xa9\x14" and script[-2:] == b"\x88\xac":
        return "p2pkh"
    if len(script) == 23 and script[:2] == b"\xa9\x14" and script[-1:] == b"\x87":
        return "p2sh"
    if len(script) == 22 and script[:2] == b"\x00\x14":
        return "p2wpkh"
    if len(script) == 34 and script[:2] == b"\x00\x20":
        return "p2wsh"
    if len(script) == 34 and script[:2] == b"\x51\x20":
        return "p2tr"
    return "unknown"


def parse_bip34_height(coinbase_script: bytes) -> int:
    if not coinbase_script:
        return 0
    l = coinbase_script[0]
    if l == 0 or l > 5 or 1 + l > len(coinbase_script):
        return 0
    raw = coinbase_script[1:1 + l]
    return int.from_bytes(raw, byteorder="little", signed=False)


def to_hex_rev(data: bytes) -> str:
    return data[::-1].hex()


@dataclass
class TxIn:
    prev_txid_be: str
    prev_vout: int
    script_sig: bytes
    sequence: int
    is_coinbase: bool


@dataclass
class TxOut:
    value_sat: int
    script_pubkey: bytes
    script_type: str


@dataclass
class Tx:
    txid: str
    version: int
    locktime: int
    vin: List[TxIn]
    vout: List[TxOut]
    raw_size: int
    base_size: int


@dataclass
class Block:
    block_hash: str
    timestamp: int
    block_height: int
    txs: List[Tx]


def parse_tx(reader: ByteReader) -> Tx:
    start = reader.pos
    version = struct.unpack("<I", reader.read(4))[0]

    marker_flag = reader.data[reader.pos:reader.pos + 2]
    has_witness = marker_flag == b"\x00\x01"
    if has_witness:
        reader.read(2)

    vin_count = reader.read_varint()
    vin: List[TxIn] = []
    for _ in range(vin_count):
        prev_hash_le = reader.read(32)
        prev_vout = reader.read_u32()
        script_len = reader.read_varint()
        script_sig = reader.read(script_len)
        sequence = reader.read_u32()
        prev_hash_be = prev_hash_le[::-1].hex()
        is_coinbase = prev_hash_le == b"\x00" * 32 and prev_vout == 0xFFFFFFFF
        vin.append(
            TxIn(
                prev_txid_be=prev_hash_be,
                prev_vout=prev_vout,
                script_sig=script_sig,
                sequence=sequence,
                is_coinbase=is_coinbase,
            )
        )

    vout_count = reader.read_varint()
    vout: List[TxOut] = []
    for _ in range(vout_count):
        value_sat = reader.read_u64()
        script_len = reader.read_varint()
        script_pubkey = reader.read(script_len)
        vout.append(
            TxOut(
                value_sat=value_sat,
                script_pubkey=script_pubkey,
                script_type=classify_script(script_pubkey),
            )
        )

    if has_witness:
        for _ in range(vin_count):
            wcount = reader.read_varint()
            for _ in range(wcount):
                wlen = reader.read_varint()
                reader.read(wlen)

    locktime = reader.read_u32()
    end = reader.pos
    raw_size = end - start

    # Build base (non-witness) serialization for txid.
    base = bytearray()
    base += struct.pack("<I", version)
    base += encode_varint(len(vin))
    for txin in vin:
        base += bytes.fromhex(txin.prev_txid_be)[::-1]
        base += struct.pack("<I", txin.prev_vout)
        base += encode_varint(len(txin.script_sig))
        base += txin.script_sig
        base += struct.pack("<I", txin.sequence)
    base += encode_varint(len(vout))
    for txout in vout:
        base += struct.pack("<Q", txout.value_sat)
        base += encode_varint(len(txout.script_pubkey))
        base += txout.script_pubkey
    base += struct.pack("<I", locktime)
    txid = to_hex_rev(dhash(bytes(base)))

    return Tx(
        txid=txid,
        version=version,
        locktime=locktime,
        vin=vin,
        vout=vout,
        raw_size=raw_size,
        base_size=len(base),
    )


def parse_blocks(blk_data: bytes) -> List[Block]:
    reader = ByteReader(blk_data)
    blocks: List[Block] = []

    while reader.remaining() > 0:
        # Expected framing: magic (4 bytes) + block length (4 bytes LE)
        if reader.remaining() < 8:
            break
        _magic = reader.read(4)
        block_len = reader.read_u32()
        if block_len == 0 or reader.remaining() < block_len:
            raise ParseError("Invalid block length in blk.dat")
        block_payload = reader.read(block_len)

        br = ByteReader(block_payload)
        header = br.read(80)
        timestamp = struct.unpack("<I", header[68:72])[0]
        block_hash = to_hex_rev(dhash(header))

        tx_count = br.read_varint()
        txs: List[Tx] = []
        for _ in range(tx_count):
            txs.append(parse_tx(br))
        if br.remaining() != 0:
            # Tolerate trailing bytes but still consider parse success.
            pass

        block_height = 0
        if txs and txs[0].vin and txs[0].vin[0].is_coinbase:
            block_height = parse_bip34_height(txs[0].vin[0].script_sig)

        blocks.append(
            Block(
                block_hash=block_hash,
                timestamp=timestamp,
                block_height=block_height,
                txs=txs,
            )
        )

    return blocks


def round_number_bucket(value_sat: int) -> bool:
    # Typical "round payment" buckets.
    for divisor in (100_000_000, 10_000_000, 1_000_000):
        if value_sat > 0 and value_sat % divisor == 0:
            return True
    return False


def percentile_median(values: List[float]) -> float:
    if not values:
        return 0.0
    return float(statistics.median(values))


def estimate_vsize(tx: Tx) -> int:
    # Conservative and deterministic estimate for fee-rate calculations.
    # Uses base and full size to approximate BIP141 weight.
    witness_bytes = max(0, tx.raw_size - tx.base_size)
    weight = tx.base_size * 4 + witness_bytes
    return max(1, math.ceil(weight / 4))


def analyze_blocks(file_name: str, blocks: List[Block]) -> Dict:
    # Global in-file lookup for outputs that can be referenced by later tx inputs.
    output_index: Dict[Tuple[str, int], TxOut] = {}
    block_results = []

    file_script_counter = Counter({k: 0 for k in SCRIPT_TYPES})
    file_fee_rates: List[float] = []
    file_flagged = 0
    file_tx_total = 0

    seen_output_scripts_by_block: Dict[str, set] = {}

    for block in blocks:
        block_script_counter = Counter({k: 0 for k in SCRIPT_TYPES})
        block_fee_rates: List[float] = []
        block_flagged = 0
        tx_rows = []
        seen_scripts = set()
        seen_output_scripts_by_block[block.block_hash] = seen_scripts

        for tx in block.txs:
            file_tx_total += 1

            in_types: List[str] = []
            input_value_sum = 0
            known_inputs = 0
            for txin in tx.vin:
                if txin.is_coinbase:
                    continue
                prev = output_index.get((txin.prev_txid_be, txin.prev_vout))
                if prev is not None:
                    known_inputs += 1
                    input_value_sum += prev.value_sat
                    in_types.append(prev.script_type)

            out_types = [o.script_type for o in tx.vout]
            out_values = [o.value_sat for o in tx.vout]

            for t in out_types:
                if t not in block_script_counter:
                    t = "unknown"
                block_script_counter[t] += 1
                file_script_counter[t] += 1

            # Heuristic: CIOH
            h_cioh = {"detected": len(tx.vin) > 1 and not tx.vin[0].is_coinbase}

            # Heuristic: Change detection
            h_change = {
                "detected": False,
                "likely_change_index": None,
                "method": "none",
                "confidence": "low",
            }
            if len(tx.vout) >= 2 and not tx.vin[0].is_coinbase:
                dominant_in_type = Counter(in_types).most_common(1)[0][0] if in_types else None
                idx = None
                method = "value_analysis"
                confidence = "medium"
                if dominant_in_type:
                    candidates = [i for i, o in enumerate(tx.vout) if o.script_type == dominant_in_type]
                    if candidates:
                        idx = min(candidates, key=lambda i: tx.vout[i].value_sat)
                        method = "script_type_match"
                        confidence = "high"
                if idx is None:
                    # common wallet order: recipient first, change second
                    idx = 1 if len(tx.vout) > 1 else 0
                    method = "output_ordering"
                    confidence = "medium"
                h_change = {
                    "detected": True,
                    "likely_change_index": idx,
                    "method": method,
                    "confidence": confidence,
                }

            # Heuristic: Address reuse
            in_script_hex = set()
            for txin in tx.vin:
                if txin.is_coinbase:
                    continue
                prev = output_index.get((txin.prev_txid_be, txin.prev_vout))
                if prev is not None:
                    in_script_hex.add(prev.script_pubkey.hex())
            out_script_hex = [o.script_pubkey.hex() for o in tx.vout]
            reuse_in_tx = any(s in in_script_hex for s in out_script_hex)
            reuse_in_block = any(s in seen_scripts for s in out_script_hex)
            h_address_reuse = {
                "detected": bool(reuse_in_tx or reuse_in_block),
                "mode": "intra_tx" if reuse_in_tx else ("intra_block" if reuse_in_block else "none"),
            }

            # Heuristic: CoinJoin
            value_counts = Counter(out_values)
            equal_value_buckets = [v for v, c in value_counts.items() if c >= 3 and v > 0]
            h_coinjoin = {
                "detected": len(tx.vin) >= 5 and len(equal_value_buckets) > 0 and len(tx.vout) >= 5,
                "equal_output_values": len(equal_value_buckets),
            }

            # Heuristic: Consolidation
            h_consolidation = {
                "detected": len(tx.vin) >= 5 and len(tx.vout) <= 2 and not tx.vin[0].is_coinbase
            }

            # Heuristic: Self transfer
            dominant_input_type = Counter(in_types).most_common(1)[0][0] if in_types else None
            same_type_out = (
                dominant_input_type is not None
                and len(out_types) > 0
                and all(t == dominant_input_type for t in out_types if t != "op_return")
            )
            h_self_transfer = {
                "detected": bool(
                    not tx.vin[0].is_coinbase
                    and same_type_out
                    and len(tx.vout) <= 3
                    and not h_coinjoin["detected"]
                )
            }

            # Heuristic: OP_RETURN
            opret_indexes = [i for i, o in enumerate(tx.vout) if o.script_type == "op_return"]
            h_op_return = {
                "detected": len(opret_indexes) > 0,
                "output_indexes": opret_indexes,
            }

            # Heuristic: Round number payment
            round_indexes = [i for i, o in enumerate(tx.vout) if round_number_bucket(o.value_sat)]
            h_round = {"detected": len(round_indexes) > 0, "output_indexes": round_indexes}

            heuristics = {
                "cioh": h_cioh,
                "change_detection": h_change,
                "address_reuse": h_address_reuse,
                "coinjoin": h_coinjoin,
                "consolidation": h_consolidation,
                "self_transfer": h_self_transfer,
                "op_return": h_op_return,
                "round_number_payment": h_round,
            }

            flagged = any(bool(v.get("detected")) for v in heuristics.values())
            if flagged:
                block_flagged += 1
                file_flagged += 1

            # Classification
            if h_coinjoin["detected"]:
                classification = "coinjoin"
            elif h_consolidation["detected"]:
                classification = "consolidation"
            elif h_self_transfer["detected"]:
                classification = "self_transfer"
            elif len(tx.vout) >= 4 and len(tx.vin) <= 2:
                classification = "batch_payment"
            elif len(tx.vin) >= 1 and len(tx.vout) >= 1 and not tx.vin[0].is_coinbase:
                classification = "simple_payment"
            else:
                classification = "unknown"

            # Fee rate estimate (only when all inputs are known and non-coinbase)
            if tx.vin and not tx.vin[0].is_coinbase and known_inputs == len(tx.vin):
                outputs_sum = sum(o.value_sat for o in tx.vout)
                fee = max(0, input_value_sum - outputs_sum)
                vsize = estimate_vsize(tx)
                fee_rate = fee / max(1, vsize)
                block_fee_rates.append(fee_rate)
                file_fee_rates.append(fee_rate)

            tx_rows.append(
                {
                    "txid": tx.txid,
                    "heuristics": heuristics,
                    "classification": classification,
                }
            )

            # Add outputs after analysis, so same-tx outputs are not treated as known inputs.
            for idx, out in enumerate(tx.vout):
                output_index[(tx.txid, idx)] = out
                seen_scripts.add(out.script_pubkey.hex())

        fee_stats_block = {
            "min_sat_vb": round(min(block_fee_rates), 2) if block_fee_rates else 0.0,
            "max_sat_vb": round(max(block_fee_rates), 2) if block_fee_rates else 0.0,
            "median_sat_vb": round(percentile_median(block_fee_rates), 2) if block_fee_rates else 0.0,
            "mean_sat_vb": round(statistics.fmean(block_fee_rates), 2) if block_fee_rates else 0.0,
        }
        block_result = {
            "block_hash": block.block_hash,
            "block_height": block.block_height,
            "timestamp": block.timestamp,
            "tx_count": len(block.txs),
            "analysis_summary": {
                "total_transactions_analyzed": len(block.txs),
                "heuristics_applied": HEURISTICS_APPLIED,
                "flagged_transactions": block_flagged,
                "script_type_distribution": {k: int(block_script_counter.get(k, 0)) for k in SCRIPT_TYPES},
                "fee_rate_stats": fee_stats_block,
            },
            "transactions": tx_rows,
        }
        block_results.append(block_result)

    file_fee_stats = {
        "min_sat_vb": round(min(file_fee_rates), 2) if file_fee_rates else 0.0,
        "max_sat_vb": round(max(file_fee_rates), 2) if file_fee_rates else 0.0,
        "median_sat_vb": round(percentile_median(file_fee_rates), 2) if file_fee_rates else 0.0,
        "mean_sat_vb": round(statistics.fmean(file_fee_rates), 2) if file_fee_rates else 0.0,
    }
    output = {
        "ok": True,
        "mode": "chain_analysis",
        "file": file_name,
        "block_count": len(block_results),
        "analysis_summary": {
            "total_transactions_analyzed": file_tx_total,
            "heuristics_applied": HEURISTICS_APPLIED,
            "flagged_transactions": file_flagged,
            "script_type_distribution": {k: int(file_script_counter.get(k, 0)) for k in SCRIPT_TYPES},
            "fee_rate_stats": file_fee_stats,
        },
        "blocks": block_results,
    }
    return output


def generate_markdown(report: Dict) -> str:
    lines = []
    lines.append(f"# Chain Analysis Report: {report['file']}")
    lines.append("")
    lines.append("## File Overview")
    lines.append("")
    lines.append(f"- Source file: `{report['file']}`")
    lines.append(f"- Number of blocks: **{report['block_count']}**")
    lines.append(
        f"- Total transactions analyzed: **{report['analysis_summary']['total_transactions_analyzed']}**"
    )
    lines.append("")
    lines.append("## Summary Statistics")
    lines.append("")
    lines.append(f"- Flagged transactions: **{report['analysis_summary']['flagged_transactions']}**")
    fr = report["analysis_summary"]["fee_rate_stats"]
    lines.append("- Fee Rate (sat/vB):")
    lines.append("")
    lines.append("| min | median | mean | max |")
    lines.append("|---:|---:|---:|---:|")
    lines.append(f"| {fr['min_sat_vb']} | {fr['median_sat_vb']} | {fr['mean_sat_vb']} | {fr['max_sat_vb']} |")
    lines.append("")
    lines.append("### Script Type Breakdown")
    lines.append("")
    lines.append("| Script Type | Count |")
    lines.append("|---|---:|")
    for k, v in report["analysis_summary"]["script_type_distribution"].items():
        lines.append(f"| {k} | {v} |")
    lines.append("")

    lines.append("## Heuristic Coverage")
    lines.append("")
    lines.append(", ".join(f"`{h}`" for h in report["analysis_summary"]["heuristics_applied"]))
    lines.append("")

    for block in report["blocks"]:
        ts = datetime.fromtimestamp(block["timestamp"], tz=timezone.utc).isoformat()
        lines.append(f"## Block `{block['block_hash']}`")
        lines.append("")
        lines.append("| Field | Value |")
        lines.append("|---|---|")
        lines.append(f"| Block hash | `{block['block_hash']}` |")
        lines.append(f"| Block height | {block['block_height']} |")
        lines.append(f"| Timestamp (UTC) | {ts} |")
        lines.append(f"| Transaction count | {block['tx_count']} |")
        lines.append(f"| Flagged transactions | {block['analysis_summary']['flagged_transactions']} |")
        lines.append("")

        lines.append("### Per-Heuristic Findings")
        lines.append("")
        counts = Counter()
        class_counts = Counter()
        notable = []
        for tx in block["transactions"]:
            class_counts[tx["classification"]] += 1
            fired = [k for k, v in tx["heuristics"].items() if v.get("detected")]
            for h in fired:
                counts[h] += 1
            if tx["classification"] in {"coinjoin", "consolidation", "self_transfer"}:
                notable.append((tx["txid"], tx["classification"], fired))

        lines.append("| Heuristic | Fired on tx count |")
        lines.append("|---|---:|")
        for h in HEURISTICS_APPLIED:
            lines.append(f"| {h} | {counts.get(h, 0)} |")
        lines.append("")

        lines.append("### Classification Mix")
        lines.append("")
        lines.append("| Classification | Count |")
        lines.append("|---|---:|")
        for cls in [
            "simple_payment",
            "consolidation",
            "coinjoin",
            "self_transfer",
            "batch_payment",
            "unknown",
        ]:
            lines.append(f"| {cls} | {class_counts.get(cls, 0)} |")
        lines.append("")

        lines.append("### Notable Transactions")
        lines.append("")
        if notable:
            lines.append("| txid | classification | fired heuristics |")
            lines.append("|---|---|---|")
            for txid, cls, fired in notable[:25]:
                fire = ", ".join(fired) if fired else "none"
                lines.append(f"| `{txid}` | {cls} | {fire} |")
        else:
            lines.append("_No high-signal notable transactions in this block based on current heuristics._")
        lines.append("")

    return "\n".join(lines) + "\n"


def cli_main() -> int:
    argv = sys.argv[1:]
    if len(argv) != 4 or argv[0] != "--block":
        return error_json("INVALID_ARGS", "Usage: cli.sh --block <blk.dat> <rev.dat> <xor.dat>")
    blk_file, rev_file, xor_file = argv[1], argv[2], argv[3]
    for path in (blk_file, rev_file, xor_file):
        if not os.path.isfile(path):
            return error_json("FILE_NOT_FOUND", f"File not found: {path}")

    try:
        with open(blk_file, "rb") as f:
            blk_data = f.read()
        blocks = parse_blocks(blk_data)
        if not blocks:
            return error_json("PARSE_ERROR", "No blocks found in blk file")

        report_json = analyze_blocks(os.path.basename(blk_file), blocks)
        report_md = generate_markdown(report_json)

        os.makedirs("out", exist_ok=True)
        stem = os.path.splitext(os.path.basename(blk_file))[0]
        json_path = os.path.join("out", f"{stem}.json")
        md_path = os.path.join("out", f"{stem}.md")
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(report_json, f, indent=2, sort_keys=False)
            f.write("\n")
        with open(md_path, "w", encoding="utf-8") as f:
            f.write(report_md)

        print(json.dumps({"ok": True, "file": os.path.basename(blk_file), "out": [json_path, md_path]}))
        return 0
    except ParseError as e:
        return error_json("PARSE_ERROR", str(e))
    except Exception as e:
        return error_json("INTERNAL_ERROR", str(e))


if __name__ == "__main__":
    sys.exit(cli_main())
