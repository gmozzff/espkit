# Changelog

## [0.2.0] - Unreleased

### Added
- Partition-table MD5 verification for the ESP-IDF `0xEBEB` checksum record.
- `esp_app_desc_t` parsing for project name, version, build time/date, ESP-IDF version, and ELF SHA-256.
- `--ghidra-script PATH` generation for detected DROM, IROM, and IRAM segments.
- NVS `BLOB_IDX` reconstruction across pages, with chunk version/count/size checks and deleted-entry coverage.

### Changed
- JSON and human-readable reports now include partition checksum and app descriptor data.
- CI covers Python 3.9 through 3.13 on Ubuntu 24.04.

## [0.1.0] - 2026-12-16

### Added
- ESP-IDF binary partition table auto-detection, parsing, and `.bin` partition carving (`partitions.py`).
- ESP32/ESP32-C3/S2/S3/C6 image header (`0xE9`) and segment parser with Ghidra Memory Map region hints (`image.py`).
- ESP32 NVS partition parser supporting namespaces, primitive integers, strings, multi-chunk blobs, and `--dump-nvs` export (`nvs.py`).
- Terminal, JSON, and Markdown report formatters (`formatter.py`) and CLI (`cli.py`).
- End-to-end synthetic ESP32-C3 flash dump test suite (`tests/test_espkit.py`) and GitHub Actions CI.
