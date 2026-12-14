"""Index a data source into the case database (file listing + metadata)."""
from __future__ import annotations

import hashlib
import os

from .fsimage import Cancelled, iter_folder, iter_image, single_file

BATCH = 2000


def hash_file(path, progress=None, cancel=lambda: False) -> str:
    h, done = hashlib.sha256(), 0
    total = os.path.getsize(path) or 1
    with open(path, "rb") as fh:
        while chunk := fh.read(4 * 1024 * 1024):
            if cancel():
                raise Cancelled()
            h.update(chunk)
            done += len(chunk)
            if progress:
                progress(f"Hashing image (SHA-256): {done * 100 // total}%")
    return h.hexdigest()


def ingest_source(case, source_id: int, hash_image: bool = True, progress=None, cancel=lambda: False):
    progress = progress or (lambda msg: None)
    src = case.get_source(source_id)
    case.update_source(source_id, status="indexing")
    try:
        if src["kind"] in ("image", "file"):
            if hash_image:
                sha = hash_file(src["path"], progress, cancel)
                case.update_source(source_id, sha256=sha)
                case.log("Evidence hashed (SHA-256)", f"{src['path']} -> {sha}")
            walker = iter_image(src["path"], cancel) if src["kind"] == "image" else [single_file(src["path"])]
        else:
            walker = iter_folder(src["path"], cancel)

        batch, total = [], 0
        for row in walker:
            batch.append(row)
            if len(batch) >= BATCH:
                case.insert_files(source_id, batch)
                total += len(batch)
                batch = []
                progress(f"Indexed {total:,} items...")
        if batch:
            case.insert_files(source_id, batch)
            total += len(batch)
        case.update_source(source_id, status="ready")
        case.log("Data source indexed", f"{src['name']}: {total} items (read-only)")
        return total
    except Cancelled:
        case.clear_files(source_id)
        case.update_source(source_id, status="cancelled")
        case.log("Indexing cancelled", src["name"])
        raise
    except Exception as exc:
        case.clear_files(source_id)
        case.update_source(source_id, status="failed")
        case.log("Indexing failed", f"{src['name']}: {exc}")
        raise
