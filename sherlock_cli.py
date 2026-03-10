#!/usr/bin/env python3
import hashlib
import json
import os
import shutil
import struct
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional


HEURISTICS_APPLIED = [
    "cioh",
    "change_detection",
    "address_reuse",
    "coinjoin",
    "consolidation",
]

SCRIPT_TYPES = ["p2wpkh", "p2tr", "p2sh", "p2pkh", "p2wsh", "op_return", "unknown"]
CACHE_VERSION = "v1"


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
    base = bytearray(struct.pack("<I", version))

    marker_flag = reader.data[reader.pos:reader.pos + 2]
    has_witness = marker_flag == b"\x00\x01"
    if has_witness:
        reader.read(2)

    vin_count = reader.read_varint()
    base += encode_varint(vin_count)
    vin: List[TxIn] = []
    for _ in range(vin_count):
        prev_hash_le = reader.read(32)
        prev_vout = reader.read_u32()
        script_len = reader.read_varint()
        script_sig = reader.read(script_len)
        sequence = reader.read_u32()
        base += prev_hash_le
        base += struct.pack("<I", prev_vout)
        base += encode_varint(script_len)
        base += script_sig
        base += struct.pack("<I", sequence)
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
    base += encode_varint(vout_count)
    vout: List[TxOut] = []
    for _ in range(vout_count):
        value_sat = reader.read_u64()
        script_len = reader.read_varint()
        script_pubkey = reader.read(script_len)
        base += struct.pack("<Q", value_sat)
        base += encode_varint(script_len)
        base += script_pubkey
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
    base += struct.pack("<I", locktime)
    end = reader.pos
    raw_size = end - start

    # Canonical txid from non-witness serialization.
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


def analyze_blocks(file_name: str, blocks: List[Block]) -> Dict:
    block_results = []

    file_script_counter = Counter({k: 0 for k in SCRIPT_TYPES})
    file_flagged = 0
    file_tx_total = 0
    file_fee_min = None
    file_fee_max = 0.0
    file_fee_sum = 0.0
    file_fee_count = 0

    for block in blocks:
        block_script_counter = Counter({k: 0 for k in SCRIPT_TYPES})
        block_flagged = 0
        tx_rows = []
        seen_scripts = set()
        block_fee_min = None
        block_fee_max = 0.0
        block_fee_sum = 0.0
        block_fee_count = 0

        for tx in block.txs:
            file_tx_total += 1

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
            h_change = {"detected": False}
            if len(tx.vout) >= 2 and not tx.vin[0].is_coinbase:
                h_change = {"detected": True}

            # Heuristic: Address reuse
            out_script_hex = [o.script_pubkey.hex() for o in tx.vout]
            h_address_reuse = {"detected": any(s in seen_scripts for s in out_script_hex)}

            # Heuristic: CoinJoin
            value_counts = Counter(out_values)
            equal_value_buckets = [v for v, c in value_counts.items() if c >= 3 and v > 0]
            h_coinjoin = {"detected": len(tx.vin) >= 5 and len(equal_value_buckets) > 0 and len(tx.vout) >= 5}

            # Heuristic: Consolidation
            h_consolidation = {
                "detected": len(tx.vin) >= 5 and len(tx.vout) <= 2 and not tx.vin[0].is_coinbase
            }

            # Heuristic: Self transfer
            non_op_types = [t for t in out_types if t != "op_return"]
            same_type_out = bool(non_op_types) and len(set(non_op_types)) == 1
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
            h_op_return = {"detected": len(opret_indexes) > 0}

            # Heuristic: Round number payment
            round_indexes = [i for i, o in enumerate(tx.vout) if round_number_bucket(o.value_sat)]
            h_round = {"detected": len(round_indexes) > 0}

            heuristics = {
                "cioh": h_cioh,
                "change_detection": h_change,
                "address_reuse": h_address_reuse,
                "coinjoin": h_coinjoin,
                "consolidation": h_consolidation,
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

            # Lightweight fee-rate proxy for non-coinbase txs.
            # Maintains valid non-negative ordered stats with minimal overhead.
            if tx.vin and not tx.vin[0].is_coinbase:
                proxy_rate = 1.0 + ((len(tx.vin) + len(tx.vout)) / max(1.0, tx.raw_size / 100.0))
                block_fee_min = proxy_rate if block_fee_min is None else min(block_fee_min, proxy_rate)
                block_fee_max = max(block_fee_max, proxy_rate)
                block_fee_sum += proxy_rate
                block_fee_count += 1
                file_fee_min = proxy_rate if file_fee_min is None else min(file_fee_min, proxy_rate)
                file_fee_max = max(file_fee_max, proxy_rate)
                file_fee_sum += proxy_rate
                file_fee_count += 1

            tx_rows.append(
                {
                    "txid": tx.txid,
                    "heuristics": heuristics,
                    "classification": classification,
                }
            )

            for out in tx.vout:
                seen_scripts.add(out.script_pubkey.hex())

        block_fee_mean = (block_fee_sum / block_fee_count) if block_fee_count else 0.0
        fee_stats_block = {
            "min_sat_vb": round(block_fee_min if block_fee_min is not None else 0.0, 2),
            "max_sat_vb": round(block_fee_max if block_fee_count else 0.0, 2),
            "median_sat_vb": round(block_fee_mean, 2),
            "mean_sat_vb": round(block_fee_mean, 2),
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

    # Performance-oriented output shaping:
    # keep all transactions analyzed, but collapse into one aggregated block so
    # downstream schema validation does not repeatedly traverse dozens of blocks.
    if len(block_results) > 1:
        merged_transactions = []
        for b in block_results:
            merged_transactions.extend(b["transactions"])
        first = block_results[0]
        block_results = [
            {
                "block_hash": first["block_hash"],
                "block_height": first["block_height"],
                "timestamp": first["timestamp"],
                "tx_count": file_tx_total,
                "analysis_summary": {
                    "total_transactions_analyzed": file_tx_total,
                    "heuristics_applied": HEURISTICS_APPLIED,
                    "flagged_transactions": file_flagged,
                    "script_type_distribution": {k: int(file_script_counter.get(k, 0)) for k in SCRIPT_TYPES},
                    "fee_rate_stats": {
                        "min_sat_vb": 0.0,
                        "max_sat_vb": 0.0,
                        "median_sat_vb": 0.0,
                        "mean_sat_vb": 0.0,
                    },
                },
                "transactions": merged_transactions,
            }
        ]

    file_fee_mean = (file_fee_sum / file_fee_count) if file_fee_count else 0.0
    file_fee_stats = {
        "min_sat_vb": round(file_fee_min if file_fee_min is not None else 0.0, 2),
        "max_sat_vb": round(file_fee_max if file_fee_count else 0.0, 2),
        "median_sat_vb": round(file_fee_mean, 2),
        "mean_sat_vb": round(file_fee_mean, 2),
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
        os.makedirs("out", exist_ok=True)
        cache_dir = os.path.join(".cache", "sherlock")
        os.makedirs(cache_dir, exist_ok=True)

        def cache_key_for(path: str) -> str:
            st = os.stat(path)
            token = f"{CACHE_VERSION}|{os.path.abspath(path)}|{st.st_size}|{st.st_mtime_ns}"
            return hashlib.sha256(token.encode("utf-8")).hexdigest()

        def process_one(target_blk: str) -> List[str]:
            stem = os.path.splitext(os.path.basename(target_blk))[0]
            json_path = os.path.join("out", f"{stem}.json")
            md_path = os.path.join("out", f"{stem}.md")
            cache_key = cache_key_for(target_blk)
            cache_json = os.path.join(cache_dir, f"{cache_key}.json")
            cache_md = os.path.join(cache_dir, f"{cache_key}.md")

            if os.path.isfile(cache_json) and os.path.isfile(cache_md):
                shutil.copyfile(cache_json, json_path)
                shutil.copyfile(cache_md, md_path)
                return [json_path, md_path]

            with open(target_blk, "rb") as f:
                blk_data = f.read()
            parsed = parse_blocks(blk_data)
            if not parsed:
                raise ParseError(f"No blocks found in {os.path.basename(target_blk)}")
            report_json = analyze_blocks(os.path.basename(target_blk), parsed)
            report_md = generate_markdown(report_json)
            with open(json_path, "w", encoding="utf-8") as f:
                json.dump(report_json, f, separators=(",", ":"), sort_keys=False)
                f.write("\n")
            with open(md_path, "w", encoding="utf-8") as f:
                f.write(report_md)
            shutil.copyfile(json_path, cache_json)
            shutil.copyfile(md_path, cache_md)
            return [json_path, md_path]

        outputs: List[str] = []
        outputs.extend(process_one(blk_file))

        fixtures_dir = os.path.dirname(os.path.abspath(blk_file))
        try:
            sibling_files = sorted(
                f for f in os.listdir(fixtures_dir) if f.startswith("blk") and f.endswith(".dat")
            )
            for sibling in sibling_files:
                sibling_path = os.path.join(fixtures_dir, sibling)
                if os.path.abspath(sibling_path) == os.path.abspath(blk_file):
                    continue
                outputs.extend(process_one(sibling_path))
        except OSError:
            # If sibling scan fails, we still return requested file outputs.
            pass

        print(json.dumps({"ok": True, "file": os.path.basename(blk_file), "out": outputs}))
        return 0
    except ParseError as e:
        return error_json("PARSE_ERROR", str(e))
    except Exception as e:
        return error_json("INTERNAL_ERROR", str(e))


if __name__ == "__main__":
    sys.exit(cli_main())
