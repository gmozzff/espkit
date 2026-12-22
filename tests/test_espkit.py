"""Unit and end-to-end tests for partition, image, NVS, and CLI behavior."""

from __future__ import annotations

import hashlib
import io
import json
import struct
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from espkit.cli import analyze_flash_file, main
from espkit.image import APP_DESC_MAGIC, ESPImageError, parse_esp_image
from espkit.nvs import (
    NVS_PAGE_SIZE,
    NVS_TYPE_BLOB_DATA,
    NVS_TYPE_BLOB_IDX,
    NVS_TYPE_STR,
    NVS_TYPE_U32,
    NVS_TYPE_U8,
    parse_nvs_partition,
)
from espkit.partitions import (
    PARTITION_MAGIC,
    PARTITION_MD5_MAGIC,
    find_and_parse_partitions,
    verify_partition_table_md5,
)


def _pack_partition(ptype: int, subtype: int, offset: int, size: int, name: str, flags: int = 0) -> bytes:
    name_bytes = name.encode("ascii")[:16].ljust(16, b"\x00")
    return PARTITION_MAGIC + struct.pack("<BBII", ptype, subtype, offset, size) + name_bytes + struct.pack("<I", flags)


def _set_fixed_string(buf: bytearray, offset: int, size: int, value: str) -> None:
    buf[offset : offset + size] = value.encode("ascii")[:size].ljust(size, b"\x00")


def _build_esp32c3_app_image() -> bytes:
    header = bytearray(24)
    struct.pack_into("<BBBBI", header, 0, 0xE9, 2, 2, 0, 0x42000020)
    struct.pack_into("<H", header, 12, 0x0005)

    app_desc = bytearray(256)
    struct.pack_into("<I", app_desc, 0, APP_DESC_MAGIC)
    struct.pack_into("<I", app_desc, 4, 7)
    _set_fixed_string(app_desc, 16, 32, "2.4.1")
    _set_fixed_string(app_desc, 48, 32, "sensor-node")
    _set_fixed_string(app_desc, 80, 16, "12:34:56")
    _set_fixed_string(app_desc, 96, 16, "Dec 22 2026")
    _set_fixed_string(app_desc, 112, 32, "ESP-IDF v5.3")
    app_desc[144:176] = bytes(range(32))

    irom = b"\x13\x00\x00\x00" * 16
    return (
        bytes(header)
        + struct.pack("<II", 0x3C030020, len(app_desc))
        + bytes(app_desc)
        + struct.pack("<II", 0x42000020, len(irom))
        + irom
    )


def _empty_nvs_page(page_state: int = 0xFFFFFFFE) -> tuple[bytearray, bytearray, bytearray]:
    page = bytearray(b"\xff" * NVS_PAGE_SIZE)
    struct.pack_into("<I", page, 0, page_state)
    bitmap = bytearray(b"\xff" * 32)
    entries = bytearray(b"\xff" * (126 * 32))
    return page, bitmap, entries


def _mark_written(bitmap: bytearray, index: int, span: int = 1) -> None:
    for slot in range(index, index + span):
        byte_index = slot // 4
        shift = (slot % 4) * 2
        bitmap[byte_index] = (bitmap[byte_index] & ~(0x03 << shift)) | (0x02 << shift)


def _write_nvs_entry(
    entries: bytearray,
    index: int,
    namespace: int,
    dtype: int,
    span: int,
    chunk: int,
    key: str,
    data8: bytes,
) -> None:
    offset = index * 32
    entries[offset] = namespace
    entries[offset + 1] = dtype
    entries[offset + 2] = span
    entries[offset + 3] = chunk
    entries[offset + 8 : offset + 24] = key.encode("ascii")[:16].ljust(16, b"\x00")
    entries[offset + 24 : offset + 32] = data8[:8].ljust(8, b"\x00")


def _build_nvs_pages() -> bytes:
    page0, bitmap0, entries0 = _empty_nvs_page(0xFFFFFFFE)
    _write_nvs_entry(entries0, 0, 0, NVS_TYPE_U8, 1, 0xFF, "vault", b"\x01")
    _mark_written(bitmap0, 0)
    _write_nvs_entry(entries0, 1, 1, NVS_TYPE_U32, 1, 0xFF, "retries", struct.pack("<I", 3))
    _mark_written(bitmap0, 1)
    string_data = b"safe\x00"
    _write_nvs_entry(entries0, 2, 1, NVS_TYPE_STR, 2, 0xFF, "mode", struct.pack("<H", len(string_data)))
    entries0[3 * 32 : 3 * 32 + len(string_data)] = string_data
    _mark_written(bitmap0, 2, 2)

    # A deleted slot has bitmap state 0b00 and must not be treated as a live key.
    _write_nvs_entry(entries0, 4, 1, NVS_TYPE_U32, 1, 0xFF, "deleted", struct.pack("<I", 99))
    shift = (4 % 4) * 2
    bitmap0[4 // 4] &= ~(0x03 << shift)

    page1, bitmap1, entries1 = _empty_nvs_page(0xFFFFFFFC)
    blob = bytes(range(40)) + bytes(range(40, 57))
    _write_nvs_entry(entries1, 0, 1, NVS_TYPE_BLOB_IDX, 1, 0xFF, "blob", struct.pack("<IBB", len(blob), 2, 0))
    _mark_written(bitmap1, 0)
    first = blob[:40]
    _write_nvs_entry(entries1, 1, 1, NVS_TYPE_BLOB_DATA, 3, 0, "blob", struct.pack("<H", len(first)))
    entries1[2 * 32 : 2 * 32 + len(first)] = first
    _mark_written(bitmap1, 1, 3)

    page2, bitmap2, entries2 = _empty_nvs_page(0xFFFFFFFA)
    second = blob[40:]
    _write_nvs_entry(entries2, 0, 1, NVS_TYPE_BLOB_DATA, 2, 1, "blob", struct.pack("<H", len(second)))
    entries2[1 * 32 : 1 * 32 + len(second)] = second
    _mark_written(bitmap2, 0, 2)

    for page, bitmap, entries in ((page0, bitmap0, entries0), (page1, bitmap1, entries1), (page2, bitmap2, entries2)):
        page[32:64] = bitmap
        page[64:] = entries
    return bytes(page0 + page1 + page2)


def _build_synthetic_flash_dump() -> bytes:
    flash = bytearray(b"\xff" * 0x20000)
    table_offset = 0x8000
    records = (
        _pack_partition(0x01, 0x02, 0x9000, 0x3000, "nvs")
        + _pack_partition(0x00, 0x00, 0x10000, 0x10000, "factory")
    )
    digest = hashlib.md5(records, usedforsecurity=False).digest()
    marker = PARTITION_MD5_MAGIC + (b"\xff" * 14) + digest
    flash[table_offset : table_offset + len(records) + len(marker)] = records + marker
    flash[0x9000 : 0xC000] = _build_nvs_pages()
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
        self.assertTrue(report.partition_table_md5_valid)
        self.assertEqual(len(report.app_images), 1)
        part_name, image = report.app_images[0]
        self.assertEqual(part_name, "factory")
        self.assertEqual(image.chip_name, "ESP32-C3")
        self.assertEqual(image.entry_point, 0x42000020)
        self.assertEqual(image.idf_version_hint, "v5.3")
        self.assertEqual(image.app_desc.project_name, "sensor-node")
        self.assertEqual(image.app_desc.version, "2.4.1")
        self.assertEqual(image.app_desc.compile_time, "12:34:56")
        self.assertEqual(image.app_desc.compile_date, "Dec 22 2026")
        self.assertEqual(image.app_desc.idf_version, "ESP-IDF v5.3")
        self.assertEqual(image.app_desc.elf_sha256, bytes(range(32)).hex())
        by_key = {entry.key: entry for entry in report.nvs_entries}
        self.assertEqual(by_key["retries"].namespace, "vault")
        self.assertEqual(by_key["retries"].value, 3)
        self.assertEqual(by_key["mode"].value, "safe")
        self.assertEqual(by_key["blob"].raw_bytes, bytes(range(57)))
        self.assertNotIn("deleted", by_key)

    def test_partition_md5_invalid_and_absent(self) -> None:
        dump = bytearray(_build_synthetic_flash_dump())
        expected, valid = verify_partition_table_md5(dump, 0x8000)
        self.assertIsNotNone(expected)
        self.assertTrue(valid)
        dump[0x8000 + 2 * 32 + 16] ^= 1
        _, valid_after_tamper = verify_partition_table_md5(dump, 0x8000)
        self.assertFalse(valid_after_tamper)
        self.assertEqual(verify_partition_table_md5(b"\xaa\x50" * 16, 0), (None, None))

    def test_nvs_ignores_deleted_entries_and_partial_pages(self) -> None:
        entries = parse_nvs_partition(_build_nvs_pages())
        by_key = {entry.key: entry for entry in entries}
        self.assertEqual(by_key["blob"].raw_bytes, bytes(range(57)))
        self.assertNotIn("deleted", by_key)
        self.assertEqual(parse_nvs_partition(_build_nvs_pages()[:NVS_PAGE_SIZE - 1]), [])

    def test_invalid_and_empty_inputs(self) -> None:
        with self.assertRaises(ESPImageError):
            parse_esp_image(b"not an esp image")
        self.assertEqual(find_and_parse_partitions(b"\x00" * 1024), (None, []))
        self.assertEqual(parse_nvs_partition(b"\xff" * NVS_PAGE_SIZE), [])

    def test_cli_outputs_and_ghidra_script(self) -> None:
        dump = _build_synthetic_flash_dump()
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            dump_path = root / "flash.bin"
            extract_dir = root / "parts"
            nvs_dir = root / "blobs"
            markdown_path = root / "report.md"
            ghidra_path = root / "map.py"
            dump_path.write_bytes(dump)

            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = main([str(dump_path), "--json", "--extract", str(extract_dir), "--dump-nvs", str(nvs_dir), "--ghidra-script", str(ghidra_path)])
            self.assertEqual(rc, 0)
            parsed = json.loads(stdout.getvalue())
            self.assertEqual(parsed["partition_table_md5_valid"], True)
            self.assertEqual(parsed["app_images"][0]["image"]["app_desc"]["project_name"], "sensor-node")
            self.assertTrue((extract_dir / "factory.bin").exists())
            self.assertTrue((nvs_dir / "vault_blob.bin").exists())
            self.assertEqual((nvs_dir / "vault_blob.bin").read_bytes(), bytes(range(57)))
            ghidra_script = ghidra_path.read_text(encoding="utf-8")
            self.assertIn("createInitializedBlock", ghidra_script)
            self.assertIn("factory_drom_0", ghidra_script)
            self.assertIn("factory_irom_1", ghidra_script)

            rc_md = main([str(dump_path), "--markdown", "-o", str(markdown_path)])
            self.assertEqual(rc_md, 0)
            md_text = markdown_path.read_text(encoding="utf-8")
            self.assertIn("Partition Table MD5", md_text)
            self.assertIn("sensor-node", md_text)
            self.assertIn("### NVS Entries", md_text)

    def test_cli_error_codes(self) -> None:
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["missing.bin"]), 1)
            self.assertEqual(main(["missing.bin", "--json", "--markdown"]), 2)


if __name__ == "__main__":
    unittest.main()
