"""Parser and path resolver for NeoX3 THFB (.thy) lookup tables."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Optional, Set

try:
    import xxhash as _xxhash  # type: ignore
except ImportError:
    _xxhash = None


def _rotl32(x: int, r: int) -> int:
    return ((x << r) | (x >> (32 - r))) & 0xFFFFFFFF


def xxh32(data: bytes, seed: int = 0) -> int:
    """Compute 32-bit xxHash32 (uses xxhash C extension if available, else pure Python)."""
    if _xxhash is not None:
        return _xxhash.xxh32_intdigest(data, seed)

    p1, p2, p3, p4, p5 = 2654435761, 2246822519, 3266489917, 668265263, 374761393
    n = len(data)
    pos = 0
    if n >= 16:
        v1 = (seed + p1 + p2) & 0xFFFFFFFF
        v2 = (seed + p2) & 0xFFFFFFFF
        v3 = seed & 0xFFFFFFFF
        v4 = (seed - p1) & 0xFFFFFFFF
        while pos <= n - 16:
            k1, k2, k3, k4 = struct.unpack_from("<IIII", data, pos)
            v1 = (_rotl32((v1 + k1 * p2) & 0xFFFFFFFF, 13) * p1) & 0xFFFFFFFF
            v2 = (_rotl32((v2 + k2 * p2) & 0xFFFFFFFF, 13) * p1) & 0xFFFFFFFF
            v3 = (_rotl32((v3 + k3 * p2) & 0xFFFFFFFF, 13) * p1) & 0xFFFFFFFF
            v4 = (_rotl32((v4 + k4 * p2) & 0xFFFFFFFF, 13) * p1) & 0xFFFFFFFF
            pos += 16
        h = (_rotl32(v1, 1) + _rotl32(v2, 7) + _rotl32(v3, 12) + _rotl32(v4, 18)) & 0xFFFFFFFF
    else:
        h = (seed + p5) & 0xFFFFFFFF

    h = (h + n) & 0xFFFFFFFF
    while pos <= n - 4:
        k = struct.unpack_from("<I", data, pos)[0]
        h = (_rotl32((h + k * p3) & 0xFFFFFFFF, 17) * p4) & 0xFFFFFFFF
        pos += 4
    while pos < n:
        h = (_rotl32((h + data[pos] * p5) & 0xFFFFFFFF, 11) * p1) & 0xFFFFFFFF
        pos += 1

    h ^= h >> 15
    h = (h * p2) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * p3) & 0xFFFFFFFF
    h ^= h >> 16
    return h


def normalize_thd_path(path: str) -> str:
    """Normalize a NeoX3 resource path (strip one leading slash, lowercase, \\ -> /)."""
    p = path.replace("\\", "/")
    if p.startswith("/"):
        p = p[1:]
    return p.lower()


def thd_hash32(rel_path: str, seed0: int, seed1: int, collisions: Set[int]) -> int:
    """Compute the 32-bit xxHash32 lookup key used by THFB (.thy / .thh) tables."""
    data = normalize_thd_path(rel_path).encode("utf-8")
    h = xxh32(data, seed0)
    if h in collisions:
        h = xxh32(data, seed1)
    return h


@dataclass(frozen=True)
class THDRecord:
    """A single 32-byte entry from a .thy (utype=11) table."""

    index: int
    path_hash: int
    stored_size: int
    content_md5: str  # 32-char lowercase hex (= 16-byte WPK/IDX key)


class THDIndex:
    """In-memory path -> 16-byte WPK/IDX key resolver loaded from a THFB .thy file."""

    def __init__(
        self,
        records_by_hash: Dict[int, THDRecord],
        seed0: int,
        seed1: int,
        collisions: Set[int],
        mount_prefix: str = "",
    ) -> None:
        self.records_by_hash = records_by_hash
        self.seed0 = seed0
        self.seed1 = seed1
        self.collisions = collisions
        self.mount_prefix = normalize_thd_path(mount_prefix).rstrip("/")
        if self.mount_prefix:
            self.mount_prefix += "/"

    def __len__(self) -> int:
        return len(self.records_by_hash)

    @classmethod
    def from_thy(cls, thy_path: str | Path, mount_prefix: str = "") -> "THDIndex":
        """Parse a THFB .thy file (utype=11: 32-bit hashes + 32-byte records)."""
        data = Path(thy_path).read_bytes()
        if len(data) < 12 or data[:4] != b"THFB":
            raise ValueError(f"Not a valid THFB file: {thy_path}")

        fb = memoryview(data)[8:]
        root_off = struct.unpack_from("<I", fb, 0)[0]

        def read_vtable_field(table_pos: int, field_idx: int) -> Optional[int]:
            vt_rel = struct.unpack_from("<i", fb, table_pos)[0]
            vt_pos = table_pos - vt_rel
            vt_size = struct.unpack_from("<H", fb, vt_pos)[0]
            slot = 4 + field_idx * 2
            if slot >= vt_size:
                return None
            field_off = struct.unpack_from("<H", fb, vt_pos + slot)[0]
            if field_off == 0:
                return None
            return table_pos + field_off

        u_field = read_vtable_field(root_off, 1)
        if u_field is None:
            raise ValueError(f"Missing union table in {thy_path}")
        u_table = u_field + struct.unpack_from("<I", fb, u_field)[0]

        rec_field = read_vtable_field(u_table, 0)
        meta_field = read_vtable_field(u_table, 1)
        if rec_field is None or meta_field is None:
            raise ValueError(f"Missing records or meta table in {thy_path}")

        rec_vec = rec_field + struct.unpack_from("<I", fb, rec_field)[0]
        rec_start = rec_vec + 4
        meta_table = meta_field + struct.unpack_from("<I", fb, meta_field)[0]

        h_field = read_vtable_field(meta_table, 0)
        s_field = read_vtable_field(meta_table, 2)
        if h_field is None or s_field is None:
            raise ValueError(f"Missing hash array or seeds in {thy_path}")

        h_vec = h_field + struct.unpack_from("<I", fb, h_field)[0]
        h_count = struct.unpack_from("<I", fb, h_vec)[0]
        hashes = struct.unpack_from(f"<{h_count}I", fb, h_vec + 4)

        collisions: Set[int] = set()
        c_field = read_vtable_field(meta_table, 1)
        if c_field is not None:
            c_vec = c_field + struct.unpack_from("<I", fb, c_field)[0]
            c_count = struct.unpack_from("<I", fb, c_vec)[0]
            collisions = set(struct.unpack_from(f"<{c_count}I", fb, c_vec + 4))

        s_vec = s_field + struct.unpack_from("<I", fb, s_field)[0]
        seed0, seed1 = struct.unpack_from("<2I", fb, s_vec + 4)

        records_by_hash: Dict[int, THDRecord] = {}
        for i, h in enumerate(hashes):
            off = rec_start + i * 32
            stored_size = struct.unpack_from("<I", fb, off)[0]
            md5_hex = bytes(fb[off + 16 : off + 32]).hex()
            records_by_hash[h] = THDRecord(
                index=i,
                path_hash=h,
                stored_size=stored_size,
                content_md5=md5_hex,
            )

        return cls(
            records_by_hash=records_by_hash,
            seed0=seed0,
            seed1=seed1,
            collisions=collisions,
            mount_prefix=mount_prefix,
        )

    def to_relative_path(self, path: str) -> str:
        """Normalize a path and strip the configured mount_prefix if present."""
        norm = normalize_thd_path(path)
        if self.mount_prefix and norm.startswith(self.mount_prefix):
            norm = norm[len(self.mount_prefix) :]
        return norm

    def lookup(self, path: str) -> Optional[THDRecord]:
        """Look up a full or package-relative path and return its THDRecord (or None)."""
        rel = self.to_relative_path(path)
        h = thd_hash32(rel, self.seed0, self.seed1, self.collisions)
        return self.records_by_hash.get(h)

    def build_name_map(self, paths: Iterable[str]) -> Dict[str, str]:
        """Resolve candidate paths into a {raw_hash_hex: normalized_path} map."""
        mapping: Dict[str, str] = {}
        for p in paths:
            rec = self.lookup(p)
            if rec is not None:
                mapping[rec.content_md5] = normalize_thd_path(p)
        return mapping
