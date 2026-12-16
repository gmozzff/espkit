"""ESP32 Non-Volatile Storage (NVS) binary partition parser."""

from __future__ import annotations

import struct
from pathlib import Path

from .models import NVSEntry

NVS_PAGE_SIZE = 4096
NVS_ENTRY_SIZE = 32
NVS_MAX_ENTRIES = 126

PAGE_EMPTY = 0xFFFFFFFF

# NVS entry data types
NVS_TYPE_U8 = 0x01
NVS_TYPE_I8 = 0x11
NVS_TYPE_U16 = 0x02
NVS_TYPE_I16 = 0x12
NVS_TYPE_U32 = 0x04
NVS_TYPE_I32 = 0x14
NVS_TYPE_U64 = 0x08
NVS_TYPE_I64 = 0x18
NVS_TYPE_STR = 0x21
NVS_TYPE_BLOB_LEGACY = 0x41
NVS_TYPE_BLOB_DATA = 0x42
NVS_TYPE_BLOB_IDX = 0x48

PRIMITIVE_FORMATS: dict[int, tuple[str, str]] = {
    NVS_TYPE_U8: ("u8", "<B"),
    NVS_TYPE_I8: ("i8", "<b"),
    NVS_TYPE_U16: ("u16", "<H"),
    NVS_TYPE_I16: ("i16", "<h"),
    NVS_TYPE_U32: ("u32", "<I"),
    NVS_TYPE_I32: ("i32", "<i"),
    NVS_TYPE_U64: ("u64", "<Q"),
    NVS_TYPE_I64: ("i64", "<q"),
}


def parse_nvs_partition(data: bytes) -> list[NVSEntry]:
    """Parse an ESP32 NVS partition image into typed NVSEntry records."""
    namespaces: dict[int, str] = {}
    raw_records: list[tuple[int, str, str, object, bytes]] = []
    blob_chunks: dict[tuple[int, str], dict[int, bytes]] = {}

    num_pages = len(data) // NVS_PAGE_SIZE
    for p in range(num_pages):
        page = data[p * NVS_PAGE_SIZE : (p + 1) * NVS_PAGE_SIZE]
        (page_state,) = struct.unpack_from("<I", page, 0)
        if page_state == PAGE_EMPTY:
            continue

        bitmap = page[32:64]
        entries_buf = page[64:]
        i = 0
        while i < NVS_MAX_ENTRIES:
            state = (bitmap[i // 4] >> ((i % 4) * 2)) & 0x03
            if state != 0x02:  # 0b10 = WRITTEN
                i += 1
                continue

            entry = entries_buf[i * NVS_ENTRY_SIZE : (i + 1) * NVS_ENTRY_SIZE]
            ns_idx = entry[0]
            dtype = entry[1]
            span = entry[2] if entry[2] > 0 else 1
            chunk_idx = entry[3]
            key = entry[8:24].split(b"\x00", 1)[0].decode("utf-8", errors="replace")

            if ns_idx == 0 and dtype == NVS_TYPE_U8:
                # Namespace definition entry
                ns_id = entry[24]
                namespaces[ns_id] = key
            elif dtype in PRIMITIVE_FORMATS:
                type_name, fmt = PRIMITIVE_FORMATS[dtype]
                (val,) = struct.unpack_from(fmt, entry, 24)
                raw_records.append((ns_idx, key, type_name, val, b""))
            elif dtype == NVS_TYPE_STR:
                (dlen,) = struct.unpack_from("<H", entry, 24)
                payload_start = (i + 1) * NVS_ENTRY_SIZE
                payload = entries_buf[payload_start : min(len(entries_buf), payload_start + dlen)]
                text = payload.rstrip(b"\x00").decode("utf-8", errors="replace")
                raw_records.append((ns_idx, key, "str", text, payload.rstrip(b"\x00")))
            elif dtype in (NVS_TYPE_BLOB_LEGACY, NVS_TYPE_BLOB_DATA):
                (dlen,) = struct.unpack_from("<H", entry, 24)
                payload_start = (i + 1) * NVS_ENTRY_SIZE
                payload = entries_buf[payload_start : min(len(entries_buf), payload_start + dlen)]
                if dtype == NVS_TYPE_BLOB_DATA:
                    blob_chunks.setdefault((ns_idx, key), {})[chunk_idx] = payload
                else:
                    raw_records.append((ns_idx, key, "blob", payload.hex(), payload))

            i += span

    results: list[NVSEntry] = []
    for ns_idx, key, type_name, val, raw in raw_records:
        ns_name = namespaces.get(ns_idx, f"ns_{ns_idx}")
        results.append(NVSEntry(namespace=ns_name, key=key, value_type=type_name, value=val, raw_bytes=raw))

    for (ns_idx, key), chunks in blob_chunks.items():
        ns_name = namespaces.get(ns_idx, f"ns_{ns_idx}")
        merged = b"".join(chunks[idx] for idx in sorted(chunks))
        results.append(
            NVSEntry(
                namespace=ns_name,
                key=key,
                value_type="blob",
                value=merged.hex(),
                raw_bytes=merged,
            )
        )

    return results


def dump_nvs_blobs(entries: list[NVSEntry], out_dir: str | Path) -> list[Path]:
    """Write all NVS blob entries to `<namespace>_<key>.bin` files."""
    dest = Path(out_dir)
    dest.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for entry in entries:
        if entry.value_type != "blob":
            continue
        safe_ns = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in entry.namespace)
        safe_key = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in entry.key)
        path = dest / f"{safe_ns}_{safe_key}.bin"
        path.write_bytes(entry.raw_bytes)
        written.append(path)
    return written
