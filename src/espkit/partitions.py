"""ESP-IDF flash partition table parser and partition carver."""

from __future__ import annotations

import struct
from pathlib import Path

from .models import PartitionEntry

PARTITION_MAGIC = b"\xaa\x50"
ENTRY_SIZE = 32
DEFAULT_TABLE_OFFSETS = (0x8000, 0x9000, 0xA000, 0x10000)

PARTITION_TYPES: dict[int, str] = {
    0x00: "app",
    0x01: "data",
}

APP_SUBTYPES: dict[int, str] = {
    0x00: "factory",
    0x10: "ota_0",
    0x11: "ota_1",
    0x12: "ota_2",
    0x13: "ota_3",
    0x20: "test",
}

DATA_SUBTYPES: dict[int, str] = {
    0x00: "ota",
    0x01: "phy",
    0x02: "nvs",
    0x03: "coredump",
    0x04: "nvs_keys",
    0x05: "efuse",
    0x06: "undefined",
    0x80: "esphttpd",
    0x81: "fat",
    0x82: "spiffs",
    0x83: "littlefs",
}


def _resolve_subtype(ptype: int, subtype: int) -> str:
    if ptype == 0x00:
        return APP_SUBTYPES.get(subtype, f"0x{subtype:02x}")
    if ptype == 0x01:
        return DATA_SUBTYPES.get(subtype, f"0x{subtype:02x}")
    return f"0x{subtype:02x}"


def parse_partition_table_at(data: bytes, table_offset: int) -> list[PartitionEntry]:
    """Parse an ESP-IDF binary partition table starting at `table_offset`."""
    entries: list[PartitionEntry] = []
    if table_offset < 0 or table_offset + ENTRY_SIZE > len(data):
        return entries

    # Partition table is at most 0xC00 bytes (96 entries)
    max_entries = min(96, (len(data) - table_offset) // ENTRY_SIZE)
    for idx in range(max_entries):
        pos = table_offset + idx * ENTRY_SIZE
        chunk = data[pos : pos + ENTRY_SIZE]
        if chunk[:2] != PARTITION_MAGIC:
            break
        ptype, subtype, offset, size = struct.unpack_from("<BBII", chunk, 2)
        raw_name = chunk[12:28].split(b"\x00", 1)[0]
        name = raw_name.decode("utf-8", errors="replace").strip() or f"part_{idx}"
        (flags,) = struct.unpack_from("<I", chunk, 28)

        entries.append(
            PartitionEntry(
                name=name,
                ptype=ptype,
                ptype_name=PARTITION_TYPES.get(ptype, f"0x{ptype:02x}"),
                subtype=subtype,
                subtype_name=_resolve_subtype(ptype, subtype),
                offset=offset,
                size=size,
                flags=flags,
            )
        )
    return entries


def find_and_parse_partitions(
    data: bytes,
    table_offset: int | None = None,
) -> tuple[int | None, list[PartitionEntry]]:
    """Locate and parse an ESP-IDF partition table in a flash dump."""
    if table_offset is not None:
        parts = parse_partition_table_at(data, table_offset)
        return (table_offset if parts else None), parts

    for candidate in DEFAULT_TABLE_OFFSETS:
        if candidate + ENTRY_SIZE <= len(data) and data[candidate : candidate + 2] == PARTITION_MAGIC:
            parts = parse_partition_table_at(data, candidate)
            if parts:
                return candidate, parts

    return None, []


def extract_partitions(
    data: bytes,
    partitions: list[PartitionEntry],
    out_dir: str | Path,
    names: list[str] | None = None,
) -> list[Path]:
    """Carve selected (or all) partitions from raw flash bytes into `.bin` files."""
    dest = Path(out_dir)
    dest.mkdir(parents=True, exist_ok=True)
    allowed = set(names) if names else None
    written: list[Path] = []

    for part in partitions:
        if allowed is not None and part.name not in allowed:
            continue
        if part.offset >= len(data) or part.size <= 0:
            continue
        safe_name = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in part.name)
        out_path = dest / f"{safe_name}.bin"
        end = min(len(data), part.offset + part.size)
        out_path.write_bytes(data[part.offset : end])
        written.append(out_path)

    return written
