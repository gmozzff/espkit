"""Unit and end-to-end tests for espkit partition, image, NVS, and CLI modules."""

from __future__ import annotations

import io
import json
import struct
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from espkit.cli import analyze_flash_file, main
from espkit.image import ESPImageError, parse_esp_image
from espkit.nvs import NVS_PAGE_SIZE, NVS_TYPE_BLOB_DATA, NVS_TYPE_STR, NVS_TYPE_U32, NVS_TYPE_U8, parse_nvs_partition
from espkit.partitions import PARTITION_MAGIC, find_and_parse_partitions


def _pack_partition(ptype: int, subtype: int, offset: int, size: int, name: str, flags: int = 0) -> bytes:
    name_bytes = name.encode("ascii")[:16].ljust(16, b"\x00")
    return PARTITION_MAGIC + struct.pack("<BBII", ptype, subtype, offset, size) + name_bytes + struct.pack("<I", flags)


def _build_esp32c3_app_image() -> bytes:
    # 24-byte header: magic=0xE9, seg_count=2, spi_mode=2, spi_speed=0, entry=0x42000020, chip_id=0x0005 (ESP32-C3)
    hdr = bytearray(24)
    struct.pack_into("<BBBBI", hdr, 0, 0xE9, 2, 2, 0, 0x42000020)
    struct.pack_into("<H", hdr, 12, 0x0005)

    drom_payload = b"ESP-IDF v5.3\x00ACCESS GRANTED\x00".ljust(64, b"\x00")
    irom_payload = b"\x13\x00\x00\x00" * 32  # RISC-V nop instructions

    seg0 = struct.pack("<II", 0x3C030020, len(drom_payload)) + drom_payload
    seg1 = struct.pack("<II", 0x42000020, len(irom_payload)) + irom_payload
    return bytes(hdr) + seg0 + seg1


def _build_nvs_page() -> bytes:
    page = bytearray(b"\xff" * NVS_PAGE_SIZE)
    # Page state = ACTIVE (0xFFFFFFFE)
    struct.pack_into("<I", page, 0, 0xFFFFFFFE)

    bitmap = bytearray(b"\xff" * 32)
    entries = bytearray(b"\xff" * (126 * 32))

    def mark_written(idx: int, span: int = 1) -> None:
        for k in range(idx, idx + span):
            byte_i = k // 4
            shift = (k % 4) * 2
            bitmap[byte_i] &= ~(0x03 << shift)
            bitmap[byte_i] |= 0x02 << shift

    def write_entry(idx: int, ns: int, dtype: int, span: int, chunk: int, key: str, data8: bytes) -> None:
        off = idx * 32
        entries[off] = ns
        entries[off + 1] = dtype
        entries[off + 2] = span
        entries[off + 3] = chunk
        entries[off + 8 : off + 24] = key.encode("ascii")[:16].ljust(16, b"\x00")
        entries[off + 24 : off + 32] = data8[:8].ljust(8, b"\x00")

    # Entry 0: Namespace 1 = "vault"
    write_entry(0, 0, NVS_TYPE_U8, 1, 0xFF, "vault", bytes([1]))
    mark_written(0, 1)

    # Entry 1: u32 key "retries" = 3
    write_entry(1, 1, NVS_TYPE_U32, 1, 0xFF, "retries", struct.pack("<I", 3))
    mark_written(1, 1)

    # Entry 2..3: string key "mode" = "safe" (span = 2)
    s_bytes = b"safe\x00"
    write_entry(2, 1, NVS_TYPE_STR, 2, 0xFF, "mode", struct.pack("<H", len(s_bytes)))
    entries[3 * 32 : 3 * 32 + len(s_bytes)] = s_bytes
    mark_written(2, 2)

    # Entry 4..6: blob key "b0" (40 bytes -> 2 data entries -> span = 3)
    blob_payload = bytes(range(40))
    write_entry(4, 1, NVS_TYPE_BLOB_DATA, 3, 0, "b0", struct.pack("<H", len(blob_payload)))
    entries[5 * 32 : 5 * 32 + len(blob_payload)] = blob_payload
    mark_written(4, 3)

    page[32:64] = bitmap
    page[64 : 64 + len(entries)] = entries
    return bytes(page)


def _build_synthetic_flash_dump() -> bytes:
    flash = bytearray(b"\xff" * 0x20000)  # 128 KB synthetic dump
    # Partition table at 0x8000
    pt = (
        _pack_partition(0x01, 0x02, 0x9000, 0x2000, "nvs")
        + _pack_partition(0x00, 0x00, 0x10000, 0x10000, "factory")
    )
    flash[0x8000 : 0x8000 + len(pt)] = pt

    # NVS at 0x9000
    nvs = _build_nvs_page()
    flash[0x9000 : 0x9000 + len(nvs)] = nvs

    # ESP32-C3 app image at 0x10000
    app = _build_esp32c3_app_image()
    flash[0x10000 : 0x10000 + len(app)] = app
    return bytes(flash)


class TestEspkitCore(unittest.TestCase):
    def test_full_flash_dump_analysis(self) -> None:
        dump = _build_synthetic_flash_dump()
        with tempfile.TemporaryDirectory() as tmpdir:
            dump_path = Path(tmpdir) / "esp32c3_flash.bin"
            dump_path.write_bytes(dump)

            _, report = analyze_flash_file(dump_path)
            self.assertEqual(report.partition_table_offset, 0x8000)
            self.assertEqual(len(report.partitions), 2)
            self.assertEqual(report.partitions[0].name, "nvs")
            self.assertEqual(report.partitions[1].name, "factory")

            self.assertEqual(len(report.app_images), 1)
            part_name, img = report.app_images[0]
            self.assertEqual(part_name, "factory")
            self.assertEqual(img.chip_name, "ESP32-C3")
            self.assertEqual(img.entry_point, 0x42000020)
            self.assertEqual(img.idf_version_hint, "v5.3")
            self.assertEqual(len(img.segments), 2)
            self.assertEqual(img.segments[0].region_guess, "drom")
            self.assertEqual(img.segments[1].region_guess, "irom")

            by_key = {e.key: e for e in report.nvs_entries}
            self.assertEqual(by_key["retries"].namespace, "vault")
            self.assertEqual(by_key["retries"].value, 3)
            self.assertEqual(by_key["mode"].value, "safe")
            self.assertEqual(by_key["b0"].raw_bytes, bytes(range(40)))

    def test_invalid_and_empty_inputs(self) -> None:
        with self.assertRaises(ESPImageError):
            parse_esp_image(b"not an esp image")
        self.assertEqual(find_and_parse_partitions(b"\x00" * 1024), (None, []))
        self.assertEqual(parse_nvs_partition(b"\xff" * 4096), [])

    def test_cli_extract_dump_json_and_markdown(self) -> None:
        dump = _build_synthetic_flash_dump()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            dump_path = tmp / "flash.bin"
            extract_dir = tmp / "parts"
            nvs_dir = tmp / "blobs"
            md_path = tmp / "report.md"
            dump_path.write_bytes(dump)

            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = main(
                    [
                        str(dump_path),
                        "--json",
                        "--extract",
                        str(extract_dir),
                        "--dump-nvs",
                        str(nvs_dir),
                    ]
                )
            self.assertEqual(rc, 0)
            parsed = json.loads(stdout.getvalue())
            self.assertEqual(parsed["partition_table_offset"], "0x8000")
            self.assertTrue((extract_dir / "factory.bin").exists())
            self.assertTrue((extract_dir / "nvs.bin").exists())
            self.assertTrue((nvs_dir / "vault_b0.bin").exists())
            self.assertEqual((nvs_dir / "vault_b0.bin").read_bytes(), bytes(range(40)))

            rc_md = main([str(dump_path), "--markdown", "-o", str(md_path)])
            self.assertEqual(rc_md, 0)
            md_text = md_path.read_text(encoding="utf-8")
            self.assertIn("### Ghidra Memory Map", md_text)
            self.assertIn("### NVS Entries", md_text)

    def test_cli_error_codes(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            self.assertEqual(main(["missing.bin"]), 1)
            self.assertEqual(main(["missing.bin", "--json", "--markdown"]), 2)


if __name__ == "__main__":
    unittest.main()
