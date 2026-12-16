"""Typed dataclasses for ESP32 flash partitions, app image segments, and NVS entries."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class PartitionEntry:
    name: str
    ptype: int
    ptype_name: str
    subtype: int
    subtype_name: str
    offset: int
    size: int
    flags: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "type": self.ptype_name,
            "subtype": self.subtype_name,
            "offset": hex(self.offset),
            "size": self.size,
            "size_hex": hex(self.size),
            "encrypted": bool(self.flags & 0x1),
        }


@dataclass(frozen=True)
class SegmentInfo:
    index: int
    load_addr: int
    size: int
    file_offset: int
    region_guess: str
    permissions: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "region": self.region_guess,
            "load_addr": hex(self.load_addr),
            "size": self.size,
            "size_hex": hex(self.size),
            "file_offset": hex(self.file_offset),
            "permissions": self.permissions,
        }


@dataclass(frozen=True)
class ESPImageInfo:
    base_offset: int
    chip_id: int
    chip_name: str
    arch_hint: str
    entry_point: int
    segment_count: int
    spi_mode: int
    segments: list[SegmentInfo] = field(default_factory=list)
    idf_version_hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_offset": hex(self.base_offset),
            "chip": self.chip_name,
            "arch_hint": self.arch_hint,
            "entry_point": hex(self.entry_point),
            "segment_count": self.segment_count,
            "idf_version_hint": self.idf_version_hint,
            "segments": [s.to_dict() for s in self.segments],
        }


@dataclass(frozen=True)
class NVSEntry:
    namespace: str
    key: str
    value_type: str
    value: Any
    raw_bytes: bytes = b""

    def to_dict(self) -> dict[str, Any]:
        val = self.raw_bytes.hex() if self.value_type == "blob" else self.value
        return {
            "namespace": self.namespace,
            "key": self.key,
            "type": self.value_type,
            "size": len(self.raw_bytes) if self.value_type in ("blob", "str") else None,
            "value": val,
        }


@dataclass(frozen=True)
class FlashAnalysisReport:
    path: str
    file_size: int
    partition_table_offset: int | None
    partitions: list[PartitionEntry] = field(default_factory=list)
    app_images: list[tuple[str, ESPImageInfo]] = field(default_factory=list)
    nvs_entries: list[NVSEntry] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.path,
            "file_size": self.file_size,
            "partition_table_offset": (
                hex(self.partition_table_offset) if self.partition_table_offset is not None else None
            ),
            "partitions": [p.to_dict() for p in self.partitions],
            "app_images": [
                {"partition": name, "image": img.to_dict()} for name, img in self.app_images
            ],
            "nvs_entries": [e.to_dict() for e in self.nvs_entries],
        }
