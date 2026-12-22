"""ESP32/ESP32-C3 binary image header parser and Ghidra Memory Map helper."""

from __future__ import annotations

import re
import struct
from typing import Optional

from .models import ESPAppDescription, ESPImageInfo, SegmentInfo

ESP_IMAGE_MAGIC = 0xE9
IMAGE_HEADER_SIZE = 24  # 8-byte common header + 16-byte extended header
SEGMENT_HEADER_SIZE = 8
APP_DESC_SIZE = 256
APP_DESC_MAGIC = 0xABCD5432

CHIP_MODELS: dict[int, tuple[str, str]] = {
    0x0000: ("ESP32", "Xtensa LX6 (32-bit little-endian)"),
    0x0002: ("ESP32-S2", "Xtensa LX7 (32-bit little-endian)"),
    0x0005: ("ESP32-C3", "RISC-V 32-bit little-endian (RV32IMC / Ghidra: RISCV:LE:32:default)"),
    0x0009: ("ESP32-S3", "Xtensa LX7 (32-bit little-endian)"),
    0x000C: ("ESP32-C2", "RISC-V 32-bit little-endian (RV32IMC)"),
    0x000D: ("ESP32-C6", "RISC-V 32-bit little-endian (RV32IMAC)"),
    0x0010: ("ESP32-H2", "RISC-V 32-bit little-endian (RV32IMAC)"),
    0x0012: ("ESP32-P4", "RISC-V 32-bit little-endian"),
}

IDF_VER_RE = re.compile(rb"v[4-6]\.\d+(?:\.\d+)?(?:-[\w.-]+)?")


class ESPImageError(ValueError):
    """Raised when bytes do not represent a valid ESP image."""


def _classify_segment_region(load_addr: int) -> tuple[str, str]:
    """Classify common ESP32/ESP32-C3 memory ranges into Ghidra block hints."""
    if 0x3C000000 <= load_addr < 0x3E000000:
        return "drom", "R"
    if 0x42000000 <= load_addr < 0x44000000:
        return "irom", "R + X"
    if 0x3FC80000 <= load_addr < 0x3FD00000 or 0x3FFB0000 <= load_addr < 0x40000000:
        return "dram", "R + W"
    if 0x40370000 <= load_addr < 0x40400000 or 0x40070000 <= load_addr < 0x400C0000:
        return "iram", "R + W + X"
    if 0x50000000 <= load_addr < 0x50004000:
        return "rtc_mem", "R + W + X"
    return "seg", "R + W"


def _decode_fixed_string(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()


def _parse_app_description(data: bytes, base_offset: int, segments: list[SegmentInfo]) -> Optional[ESPAppDescription]:
    """Read the 256-byte esp_app_desc_t at the start of the first DROM segment."""
    for segment in segments:
        if segment.region_guess != "drom" or segment.size < APP_DESC_SIZE:
            continue
        start = base_offset + segment.file_offset
        if start < 0 or start + APP_DESC_SIZE > len(data):
            continue
        raw = data[start : start + APP_DESC_SIZE]
        (magic,) = struct.unpack_from("<I", raw, 0)
        if magic != APP_DESC_MAGIC:
            continue
        (secure_version,) = struct.unpack_from("<I", raw, 4)
        return ESPAppDescription(
            magic=magic,
            secure_version=secure_version,
            version=_decode_fixed_string(raw[16:48]),
            project_name=_decode_fixed_string(raw[48:80]),
            compile_time=_decode_fixed_string(raw[80:96]),
            compile_date=_decode_fixed_string(raw[96:112]),
            idf_version=_decode_fixed_string(raw[112:144]),
            elf_sha256=raw[144:176].hex(),
        )
    return None


def parse_esp_image(data: bytes, base_offset: int = 0) -> ESPImageInfo:
    """Parse an ESP-IDF image header (0xE9) and walk all loadable segments."""
    if base_offset < 0 or base_offset + IMAGE_HEADER_SIZE > len(data):
        raise ESPImageError("Buffer too small for ESP image header.")

    magic, seg_count, spi_mode, _spi_speed_size, entry_point = struct.unpack_from(
        "<BBBBI", data, base_offset
    )
    if magic != ESP_IMAGE_MAGIC:
        raise ESPImageError(f"Invalid ESP image magic 0x{magic:02x} at {hex(base_offset)} (expected 0xe9).")

    # Extended header bytes [8..24): wp_pin(1), spi_pin_drv(3), chip_id(2), ...
    (chip_id,) = struct.unpack_from("<H", data, base_offset + 12)
    chip_name, arch_hint = CHIP_MODELS.get(chip_id, (f"Unknown (0x{chip_id:04x})", "Unknown"))

    segments: list[SegmentInfo] = []
    cursor = base_offset + IMAGE_HEADER_SIZE

    for idx in range(seg_count):
        if cursor + SEGMENT_HEADER_SIZE > len(data):
            break
        load_addr, seg_len = struct.unpack_from("<II", data, cursor)
        seg_file_offset = cursor + SEGMENT_HEADER_SIZE
        if seg_len > len(data) - seg_file_offset:
            # Truncated segment; still record bounded metadata safely
            seg_len = max(0, len(data) - seg_file_offset)
        region, perms = _classify_segment_region(load_addr)
        segments.append(
            SegmentInfo(
                index=idx,
                load_addr=load_addr,
                size=seg_len,
                file_offset=seg_file_offset - base_offset,
                region_guess=region,
                permissions=perms,
            )
        )
        cursor = seg_file_offset + seg_len

    # Look for ESP-IDF version string in the first 4 KB of the image
    probe = data[base_offset : min(len(data), base_offset + 4096)]
    ver_match = IDF_VER_RE.search(probe)
    idf_version = ver_match.group().decode("ascii", errors="ignore") if ver_match else None
    app_desc = _parse_app_description(data, base_offset, segments)

    return ESPImageInfo(
        base_offset=base_offset,
        chip_id=chip_id,
        chip_name=chip_name,
        arch_hint=arch_hint,
        entry_point=entry_point,
        segment_count=seg_count,
        spi_mode=spi_mode,
        segments=segments,
        idf_version_hint=idf_version,
        app_desc=app_desc,
    )
