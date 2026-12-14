"""Read-only access to disk images (via The Sleuth Kit) and plain folders."""
from __future__ import annotations

import os
from pathlib import Path

import pytsk3

CHUNK = 1024 * 1024


class Cancelled(Exception):
    pass


def fs_type_name(fs) -> str:
    ft = fs.info.ftype
    for n in dir(pytsk3):
        if (n.startswith("TSK_FS_TYPE_") and getattr(pytsk3, n) == ft
                and not any(x in n for x in ("DETECT", "SUPP"))):
            return n[len("TSK_FS_TYPE_"):]
    return "UNKNOWN"


def _ext(name: str) -> str:
    return name.rsplit(".", 1)[-1].lower() if "." in name.strip(".") else ""


def _partitions(img):
    found = []
    try:
        vol = pytsk3.Volume_Info(img)
        for part in vol:
            if part.flags != pytsk3.TSK_VS_PART_FLAG_ALLOC:
                continue
            offset = part.start * vol.info.block_size
            try:
                found.append((part.addr, offset, pytsk3.FS_Info(img, offset=offset)))
            except IOError:
                continue
    except IOError:
        pass
    if not found:  # bare file system with no partition table
        try:
            found.append((0, 0, pytsk3.FS_Info(img, offset=0)))
        except IOError:
            pass
    return found


def _row(parent, name, path, is_dir, size=0, m=0, a=0, c=0, cr=0, deleted=0,
         fs_type=None, vol_offset=0, inode=None):
    return dict(parent=parent, name=name, path=path, is_dir=int(is_dir), size=size or 0,
                mtime=m or 0, atime=a or 0, ctime=c or 0, crtime=cr or 0, deleted=int(deleted),
                ext="" if is_dir else _ext(name), fs_type=fs_type, vol_offset=vol_offset, inode=inode)


def iter_image(path, cancel=lambda: False):
    img = pytsk3.Img_Info(str(path))
    parts = _partitions(img)
    if not parts:
        raise RuntimeError("No supported file system found in this image "
                           "(supported: raw/dd images with FAT, NTFS, ext, HFS+ ...).")
    for addr, offset, fs in parts:
        ftype = fs_type_name(fs)
        vol_path = f"/vol{addr}"
        yield _row("/", f"vol{addr} ({ftype})", vol_path, True, fs_type=ftype, vol_offset=offset)
        yield from _walk(fs.open_dir(path="/"), vol_path, ftype, offset, cancel, set(), 0)


def _walk(directory, disp_dir, ftype, offset, cancel, seen, depth):
    if depth > 48:
        return
    for entry in directory:
        if cancel():
            raise Cancelled()
        info = entry.info
        if info.name is None or info.meta is None:
            continue
        raw = info.name.name
        if raw in (b".", b".."):
            continue
        name = raw.decode("utf-8", "replace")
        if name.endswith("(Volume Label Entry)"):
            continue
        meta = info.meta
        is_dir = meta.type == pytsk3.TSK_FS_META_TYPE_DIR
        deleted = bool(meta.flags & pytsk3.TSK_FS_META_FLAG_UNALLOC)
        path = disp_dir.rstrip("/") + "/" + name
        yield _row(disp_dir, name, path, is_dir, meta.size, meta.mtime, meta.atime, meta.ctime,
                   getattr(meta, "crtime", 0), deleted, ftype, offset, meta.addr)
        if is_dir and not deleted and meta.addr not in seen:
            seen.add(meta.addr)
            try:
                sub = entry.as_directory()
            except (IOError, AttributeError):
                continue
            yield from _walk(sub, path, ftype, offset, cancel, seen, depth + 1)


def single_file(path):
    path = Path(path)
    st = path.stat()
    return _row("/", path.name, "/" + path.name, False, st.st_size,
                int(st.st_mtime), int(st.st_atime), int(st.st_ctime), int(getattr(st, "st_birthtime", 0)), fs_type="FILE")


def iter_folder(root, cancel=lambda: False):
    root = Path(root)

    def walk(directory: Path, disp: str):
        try:
            entries = sorted(os.scandir(directory), key=lambda e: e.name.lower())
        except OSError:
            return
        for e in entries:
            if cancel():
                raise Cancelled()
            try:
                if e.is_symlink() or (hasattr(e, "is_junction") and e.is_junction()):
                    continue
                st = e.stat(follow_symlinks=False)
                is_dir = e.is_dir(follow_symlinks=False)
            except OSError:
                continue
            path = disp.rstrip("/") + "/" + e.name
            yield _row(disp, e.name, path, is_dir, 0 if is_dir else st.st_size,
                       int(st.st_mtime), int(st.st_atime), int(st.st_ctime), 0, False, "FOLDER")
            if is_dir:
                yield from walk(Path(e.path), path)

    yield from walk(root, "/")


class EvidenceReader:
    """Opens evidence read-only and reads file content by inode or path."""

    def __init__(self):
        self._cache = {}

    def _fs(self, image_path: str, offset: int):
        key = (image_path, offset)
        if key not in self._cache:
            img = pytsk3.Img_Info(image_path)
            self._cache[key] = (img, pytsk3.FS_Info(img, offset=offset))
        return self._cache[key][1]

    @staticmethod
    def local_path(source, f):
        root = Path(source["path"]).resolve()
        real = root if source["kind"] == "file" else (root / f["path"].lstrip("/")).resolve()
        if real != root and root not in real.parents:
            raise ValueError("File is outside the evidence folder.")
        return real

    def read(self, source, f, offset: int = 0, length: int = CHUNK) -> bytes:
        if source["kind"] in ("folder", "file"):
            with self.local_path(source, f).open("rb") as fh:
                fh.seek(offset)
                return fh.read(length)
        size = f["size"] or 0
        if offset >= size:
            return b""
        obj = self._fs(source["path"], f["vol_offset"]).open_meta(inode=f["inode"])
        return obj.read_random(offset, min(length, size - offset))

    def iter_chunks(self, source, f, chunk: int = CHUNK):
        offset, size = 0, f["size"] or 0
        if source["kind"] in ("folder", "file"):
            with self.local_path(source, f).open("rb") as fh:
                while data := fh.read(chunk):
                    offset += len(data)
                    yield data
            if offset != size:
                raise IOError("Evidence size changed since indexing.")
            return
        while offset < size:
            data = self.read(source, f, offset, chunk)
            if not data:
                raise IOError("Evidence ended before its indexed size.")
            yield data
            offset += len(data)


def hexdump(data: bytes, base: int = 0) -> str:
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hx = " ".join(f"{b:02x}" for b in chunk).ljust(47)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + i:08x}  {hx}  {asc}")
    return "\n".join(lines)
