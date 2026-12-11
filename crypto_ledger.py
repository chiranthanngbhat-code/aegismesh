"""Tamper-evident SHA-256 hash-chain and binary Merkle-root audit ledger."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
import uuid
from typing import Any

from backend.database import utc_now_iso

_LEDGER_LOCK = threading.Lock()
_TAMPER_BACKUP: dict[int, dict[str, str]] = {}

GENESIS_PREV_HASH = "0" * 64


def canonical_json(data: Any) -> str:
    """Serialize data deterministically for cryptographic hashing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str) -> str:
    """Return lowercase SHA-256 hex digest of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def compute_merkle_root(hashes: list[str]) -> str:
    """Compute binary Merkle tree root over an ordered list of hex digests."""
    if not hashes:
        return GENESIS_PREV_HASH
    level = list(hashes)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            combined = f"{level[idx]}|{level[idx + 1]}"
            next_level.append(sha256_hex(combined))
        level = next_level
    return level[0]


def compute_block_hash(
    seq_no: int,
    prev_hash: str,
    payload_hash: str,
    event_type: str,
    ref_id: str,
    actor: str,
    summary: str,
    created_at: str,
) -> str:
    """Compute the deterministic SHA-256 hash binding block header and payload."""
    preimage = "|".join(
        [
            str(seq_no),
            prev_hash,
            payload_hash,
            event_type,
            ref_id,
            actor,
            summary,
            created_at,
        ]
    )
    return sha256_hex(preimage)


def append_block(
    conn: sqlite3.Connection,
    event_type: str,
    ref_id: str,
    actor: str,
    summary: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Append a cryptographically chained block to audit_ledger."""
    with _LEDGER_LOCK:
        rows = conn.execute(
            "SELECT seq_no, block_hash FROM audit_ledger ORDER BY seq_no ASC"
        ).fetchall()

        if rows:
            last_seq = int(rows[-1]["seq_no"])
            prev_hash = str(rows[-1]["block_hash"])
            existing_hashes = [str(r["block_hash"]) for r in rows]
        else:
            last_seq = 0
            prev_hash = GENESIS_PREV_HASH
            existing_hashes = []

        seq_no = last_seq + 1
        block_id = f"BLK-{seq_no:05d}-{uuid.uuid4().hex[:6].upper()}"
        created_at = utc_now_iso()
        payload_json = canonical_json(payload)
        payload_hash = sha256_hex(payload_json)
        block_hash = compute_block_hash(
            seq_no=seq_no,
            prev_hash=prev_hash,
            payload_hash=payload_hash,
            event_type=event_type,
            ref_id=ref_id,
            actor=actor,
            summary=summary,
            created_at=created_at,
        )
        merkle_root = compute_merkle_root(existing_hashes + [block_hash])

        conn.execute(
            """
            INSERT INTO audit_ledger (
                seq_no, block_id, event_type, ref_id, actor, summary,
                payload_json, payload_hash, prev_hash, block_hash, merkle_root, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                seq_no,
                block_id,
                event_type,
                ref_id,
                actor,
                summary,
                payload_json,
                payload_hash,
                prev_hash,
                block_hash,
                merkle_root,
                created_at,
            ),
        )
        conn.commit()

        return {
            "seq_no": seq_no,
            "block_id": block_id,
            "event_type": event_type,
            "ref_id": ref_id,
            "actor": actor,
            "summary": summary,
            "payload_hash": payload_hash,
            "prev_hash": prev_hash,
            "block_hash": block_hash,
            "merkle_root": merkle_root,
            "created_at": created_at,
        }


def verify_ledger(conn: sqlite3.Connection) -> dict[str, Any]:
    """Recompute every SHA-256 link and Merkle root to detect any tampering."""
    started = time.perf_counter()
    rows = conn.execute(
        "SELECT * FROM audit_ledger ORDER BY seq_no ASC"
    ).fetchall()

    if not rows:
        return {
            "valid": True,
            "status": "EMPTY",
            "total_blocks": 0,
            "verified_blocks": 0,
            "latest_merkle_root": GENESIS_PREV_HASH,
            "tampered_seq": None,
            "errors": [],
            "checked_in_ms": round((time.perf_counter() - started) * 1000, 3),
        }

    expected_prev = GENESIS_PREV_HASH
    running_hashes: list[str] = []
    errors: list[str] = []
    tampered_seq: int | None = None
    verified_blocks = 0

    for idx, row in enumerate(rows, start=1):
        seq_no = int(row["seq_no"])
        row_errors: list[str] = []

        if seq_no != idx:
            row_errors.append(f"Sequence gap: expected seq_no={idx}, got {seq_no}")

        recomputed_payload_hash = sha256_hex(str(row["payload_json"]))
        if recomputed_payload_hash != row["payload_hash"]:
            row_errors.append(
                f"Block #{seq_no} payload_hash mismatch (data modified)"
            )

        if row["prev_hash"] != expected_prev:
            row_errors.append(
                f"Block #{seq_no} prev_hash broken (expected {expected_prev[:12]}..., got {str(row['prev_hash'])[:12]}...)"
            )

        recomputed_block_hash = compute_block_hash(
            seq_no=seq_no,
            prev_hash=str(row["prev_hash"]),
            payload_hash=str(row["payload_hash"]),
            event_type=str(row["event_type"]),
            ref_id=str(row["ref_id"]),
            actor=str(row["actor"]),
            summary=str(row["summary"]),
            created_at=str(row["created_at"]),
        )
        if recomputed_block_hash != row["block_hash"]:
            row_errors.append(
                f"Block #{seq_no} block_hash invalid (expected {recomputed_block_hash[:12]}..., stored {str(row['block_hash'])[:12]}...)"
            )

        running_hashes.append(str(row["block_hash"]))
        recomputed_merkle = compute_merkle_root(running_hashes)
        if recomputed_merkle != row["merkle_root"]:
            row_errors.append(
                f"Block #{seq_no} Merkle root mismatch"
            )

        if row_errors:
            if tampered_seq is None:
                tampered_seq = seq_no
            errors.extend(row_errors)
        else:
            verified_blocks += 1

        expected_prev = str(row["block_hash"])

    valid = len(errors) == 0
    return {
        "valid": valid,
        "status": "VERIFIED" if valid else "TAMPER_DETECTED",
        "total_blocks": len(rows),
        "verified_blocks": verified_blocks,
        "latest_merkle_root": str(rows[-1]["merkle_root"]),
        "tampered_seq": tampered_seq,
        "errors": errors,
        "tamper_demo_active": len(_TAMPER_BACKUP) > 0,
        "checked_in_ms": round((time.perf_counter() - started) * 1000, 3),
    }


def simulate_tamper(conn: sqlite3.Connection, seq_no: int | None = None) -> dict[str, Any]:
    """Deliberately alter a ledger record (for live interview tamper-detection demos)."""
    with _LEDGER_LOCK:
        if seq_no is None:
            row = conn.execute(
                "SELECT seq_no, summary FROM audit_ledger WHERE seq_no > 1 ORDER BY seq_no DESC LIMIT 1"
            ).fetchone()
            if row is None:
                row = conn.execute(
                    "SELECT seq_no, summary FROM audit_ledger ORDER BY seq_no ASC LIMIT 1"
                ).fetchone()
        else:
            row = conn.execute(
                "SELECT seq_no, summary FROM audit_ledger WHERE seq_no = ?",
                (seq_no,),
            ).fetchone()

        if row is None:
            raise ValueError("No ledger blocks exist to tamper with.")

        target_seq = int(row["seq_no"])
        if target_seq not in _TAMPER_BACKUP:
            _TAMPER_BACKUP[target_seq] = {"summary": str(row["summary"])}

        forged_summary = "[FORGED BY INSIDER] Decision overwritten to ALLOW without review"
        conn.execute(
            "UPDATE audit_ledger SET summary = ? WHERE seq_no = ?",
            (forged_summary, target_seq),
        )
        conn.commit()
        return {
            "tampered_seq": target_seq,
            "forged_summary": forged_summary,
            "verification": verify_ledger(conn),
        }


def restore_tamper_demo(conn: sqlite3.Connection) -> dict[str, Any]:
    """Restore records altered by simulate_tamper back to their authentic state."""
    with _LEDGER_LOCK:
        restored_seqs: list[int] = []
        for seq_no, original in list(_TAMPER_BACKUP.items()):
            conn.execute(
                "UPDATE audit_ledger SET summary = ? WHERE seq_no = ?",
                (original["summary"], seq_no),
            )
            restored_seqs.append(seq_no)
            _TAMPER_BACKUP.pop(seq_no, None)
        conn.commit()
        return {
            "restored_seqs": restored_seqs,
            "verification": verify_ledger(conn),
        }
