"""ESP32 Non-Volatile Storage (NVS) binary partition parser."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Optional, Union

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


def _entry_payload(entries: bytes, entry_index: int, span: int, data_size: int) -> Optional[bytes]:
    """Read a variable-length value without crossing its declared entry span."""
    capacity = max(0, min(span - 1, NVS_MAX_ENTRIES - entry_index - 1)) * NVS_ENTRY_SIZE
    if data_size > capacity:
        return None
    start = (entry_index + 1) * NVS_ENTRY_SIZE
    end = start + data_size
    return entries[start:end] if end <= len(entries) else None


def parse_nvs_partition(data: bytes) -> list[NVSEntry]:
    """Parse full NVS pages, honoring bitmap state, entry spans, and blob indexes."""
    namespaces: dict[int, str] = {}
    raw_records: list[tuple[int, str, str, object, bytes]] = []
    blob_indexes: dict[tuple[int, str], list[tuple[int, int, int]]] = {}
    blob_chunks: dict[tuple[int, str, int], dict[int, bytes]] = {}

    for page_offset in range(0, len(data) - NVS_PAGE_SIZE + 1, NVS_PAGE_SIZE):
        page = data[page_offset : page_offset + NVS_PAGE_SIZE]
        (page_state,) = struct.unpack_from("<I", page, 0)
        if page_state == PAGE_EMPTY:
            continue

        bitmap = page[32:64]
        entries_buf = page[64:]
        index = 0
        while index < NVS_MAX_ENTRIES:
            state = (bitmap[index // 4] >> ((index % 4) * 2)) & 0x03
            if state != 0x02:  # 0b10 is WRITTEN; erased/deleted entries are ignored.
                index += 1
                continue

            entry = entries_buf[index * NVS_ENTRY_SIZE : (index + 1) * NVS_ENTRY_SIZE]
            ns_idx, dtype, stored_span, chunk_idx = entry[:4]
            span = stored_span or 1
            if span > NVS_MAX_ENTRIES - index:
                index += 1
                continue
            key = entry[8:24].split(b"\x00", 1)[0].decode("utf-8", errors="replace")

            if ns_idx == 0 and dtype == NVS_TYPE_U8:
                namespaces[entry[24]] = key
            elif dtype in PRIMITIVE_FORMATS:
                type_name, fmt = PRIMITIVE_FORMATS[dtype]
                (value,) = struct.unpack_from(fmt, entry, 24)
                raw_records.append((ns_idx, key, type_name, value, b""))
            elif dtype == NVS_TYPE_STR:
                (data_size,) = struct.unpack_from("<H", entry, 24)
                payload = _entry_payload(entries_buf, index, span, data_size)
                if payload is not None:
                    raw_records.append(
                        (ns_idx, key, "str", payload.rstrip(b"\x00").decode("utf-8", errors="replace"), payload.rstrip(b"\x00"))
                    )
            elif dtype == NVS_TYPE_BLOB_LEGACY:
                (data_size,) = struct.unpack_from("<H", entry, 24)
                payload = _entry_payload(entries_buf, index, span, data_size)
                if payload is not None:
                    raw_records.append((ns_idx, key, "blob", payload.hex(), payload))
            elif dtype == NVS_TYPE_BLOB_DATA:
                (data_size,) = struct.unpack_from("<H", entry, 24)
                payload = _entry_payload(entries_buf, index, span, data_size)
                if payload is not None and chunk_idx != 0xFF:
                    version = chunk_idx & 0x80
                    ordinal = chunk_idx & 0x7F
                    key_id = (ns_idx, key, version)
                    blob_chunks.setdefault(key_id, {})[ordinal] = payload
            elif dtype == NVS_TYPE_BLOB_IDX:
                total_size = struct.unpack_from("<I", entry, 24)[0]
                chunk_count = entry[28]
                version = entry[29] & 0x80
                if chunk_count <= 0x80:
                    blob_indexes.setdefault((ns_idx, key), []).append((total_size, chunk_count, version))

            index += span

    results: list[NVSEntry] = []
    for ns_idx, key, type_name, value, raw in raw_records:
        namespace = namespaces.get(ns_idx, f"ns_{ns_idx}")
        results.append(NVSEntry(namespace=namespace, key=key, value_type=type_name, value=value, raw_bytes=raw))

    emitted_blob_keys: set[tuple[int, str]] = set()
    for (ns_idx, key), candidates in blob_indexes.items():
        for total_size, chunk_count, version in reversed(candidates):
            chunks = blob_chunks.get((ns_idx, key, version), {})
            if chunk_count and not all(ordinal in chunks for ordinal in range(chunk_count)):
                continue
            merged = b"".join(chunks[ordinal] for ordinal in range(chunk_count))
            if total_size > len(merged):
                continue
            merged = merged[:total_size]
            namespace = namespaces.get(ns_idx, f"ns_{ns_idx}")
            results.append(NVSEntry(namespace=namespace, key=key, value_type="blob", value=merged.hex(), raw_bytes=merged))
            emitted_blob_keys.add((ns_idx, key))
            break

    # Older images may contain BLOB_DATA without a BLOB_IDX. Preserve contiguous,
    # zero-based chunks only; gaps and version fragments are treated as incomplete.
    for (ns_idx, key, _version), chunks in blob_chunks.items():
        if (ns_idx, key) in emitted_blob_keys or not chunks:
            continue
        if sorted(chunks) != list(range(max(chunks) + 1)):
            continue
        merged = b"".join(chunks[index] for index in range(len(chunks)))
        namespace = namespaces.get(ns_idx, f"ns_{ns_idx}")
        results.append(NVSEntry(namespace=namespace, key=key, value_type="blob", value=merged.hex(), raw_bytes=merged))
        emitted_blob_keys.add((ns_idx, key))

    return results


def dump_nvs_blobs(entries: list[NVSEntry], out_dir: Union[str, Path]) -> list[Path]:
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
