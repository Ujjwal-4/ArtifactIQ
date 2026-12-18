"""Independent custody checkpoints. No secrets or trusted state in the case DB."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re

FORMAT = "ArtifactIQ.custody.v1"
FIELDS = ("id", "ts", "actor", "action", "details", "prev_hash", "entry_hash")
HEX = re.compile("[0-9a-f]{64}")
ROUNDS = 600_000


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def scan(rows, expected=None):
    from .case import GENESIS, _entry_hash
    prev = GENESIS
    digest = hashlib.sha256()
    count = 0
    for count, row in enumerate(rows, 1):
        entry = row["id"]
        if (entry != count or type(row["ts"]) is not int
                or any(not isinstance(row[k], str) for k in FIELDS[2:])
                or row["prev_hash"] != prev
                or row["entry_hash"] != _entry_hash(prev, row["ts"], row["actor"], row["action"], row["details"])):
            return False, entry, count, None
        prev = row["entry_hash"]
        # Also bind row IDs and field boundaries, ambiguous in the legacy pipe-joined hash.
        digest.update(canonical([row[k] for k in FIELDS]) + b"\n")
        if expected and count == expected["entry_count"]:
            if prev != expected["entry_hash"] or digest.hexdigest() != expected["ledger_sha256"]:
                raise ValueError(f"History differs from the checkpoint at or before entry #{count}.")
    if expected and count < expected["entry_count"]:
        raise ValueError(f"Ledger is shorter than the checkpoint ({count} of {expected['entry_count']} entries).")
    if not count:
        return False, 1, 0, None
    return True, None, count, dict(format=FORMAT, entry_count=count, entry_hash=prev,
                                   ledger_sha256=digest.hexdigest())


def snapshot(case, rows=None):
    if rows is None:
        rows = case.conn().execute("SELECT * FROM custody ORDER BY id")
    ok, bad, _, checkpoint = scan(rows)
    if not ok:
        raise ValueError(f"Custody chain failed at entry #{bad}. Cannot create a trusted checkpoint.")
    return checkpoint


def mac(fields, password):
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(fields["salt"]), ROUNDS)
    return hmac.digest(key, canonical(fields), "sha256").hex()


def protect(checkpoint, password):
    if len(password.strip()) < 14:
        raise ValueError("Use a unique passphrase of at least 14 characters.")
    fields = dict(checkpoint, salt=os.urandom(16).hex())
    return dict(fields, hmac_sha256=mac(fields, password))


def validate(checkpoint, password=None):
    if not isinstance(checkpoint, dict):
        raise ValueError("Expected a custody checkpoint.")
    data = checkpoint.copy()
    tag = data.pop("hmac_sha256", None)
    signed = "hmac_sha256" in checkpoint
    keys = {"format", "entry_count", "entry_hash", "ledger_sha256"}
    if signed:
        keys.add("salt")
    if (set(data) != keys or data["format"] != FORMAT or type(data["entry_count"]) is not int
            or not 0 < data["entry_count"] < 2**63
            or any(not isinstance(data[k], str) or not HEX.fullmatch(data[k])
                   for k in ("entry_hash", "ledger_sha256"))):
        raise ValueError("Invalid checkpoint fields or unsupported format.")
    if signed:
        if not password:
            raise ValueError("This checkpoint requires the examiner passphrase.")
        if (not isinstance(tag, str) or not HEX.fullmatch(tag) or not isinstance(data["salt"], str)
                or not re.fullmatch("[0-9a-f]{32}", data["salt"])
                or not hmac.compare_digest(tag, mac(data, password))):
            raise ValueError("Checkpoint authentication failed. Check the passphrase and file integrity.")
    elif password is not None:
        raise ValueError("Expected an HMAC-protected checkpoint. This file is unsigned.")
    return data


def compare(case, checkpoint, password=None):
    expected = validate(checkpoint, password)
    ok, bad, count, _ = scan(case.conn().execute("SELECT * FROM custody ORDER BY id"), expected)
    if not ok:
        raise ValueError(f"Custody chain failed at entry #{bad}.")
    return count - expected["entry_count"]


def read_checkpoint(path):
    with open(path, "rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("Select the small .custody.json checkpoint next to the export.")
    try:
        obj = json.loads(raw)
    except (ValueError, RecursionError):
        raise ValueError("Invalid checkpoint JSON.") from None
    if isinstance(obj, list) and obj:
        obj = obj[-1]
    if not isinstance(obj, dict):
        raise ValueError("Select a custody checkpoint JSON file.")
    return obj.get("custody_checkpoint", obj)


def write_checkpoint(path, checkpoint):
    # Never replace a previously trusted checkpoint, even on a repeated export.
    with Path(path).open("x", encoding="utf-8") as out:
        json.dump(checkpoint, out, indent=2)


def companion(case, path):
    from .reports import check_output
    checkpoint = snapshot(case)
    base = Path(str(path) + ".custody.json")
    check_output(case, base)
    try:
        write_checkpoint(base, checkpoint)
    except FileExistsError:
        base = Path(f"{path}.{checkpoint['entry_count']}-{os.urandom(4).hex()}.custody.json")
        check_output(case, base)
        write_checkpoint(base, checkpoint)
    return base
