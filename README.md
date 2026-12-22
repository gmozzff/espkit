<div align="center">

<h1>espkit</h1>

<p>
  <b>Zero-dependency ESP32 / ESP32-C3 Flash Dump, Partition, Ghidra Memory-Map &amp; NVS Analyzer</b>
</p>

<p>
  <img src="https://img.shields.io/badge/Python-3.9%2B-0D1117?style=flat-square&logo=python&logoColor=58A6FF" alt="Python 3.9+" />
  <img src="https://img.shields.io/badge/Dependencies-0-0D1117?style=flat-square&logoColor=3FB950" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/License-MIT-0D1117?style=flat-square&logoColor=C9D1D9" alt="MIT License" />
</p>

</div>

## 1. Project Overview

`espkit` is a pure-Python command-line toolkit for reverse engineering **ESP32 / ESP32-C3 / ESP32-S2 / ESP32-S3** firmware flash dumps. Instead of manually calculating `dd` offsets, hand-parsing NVS pages, and computing Ghidra memory-map segments from hex dumps, `espkit` automates the entire initial firmware triage workflow in one command.

## 2. Features

- **Partition Table Auto-Detection & Carving:** Locates ESP-IDF binary partition tables (`0x8000` or custom `--table-offset`), lists partitions (`nvs`, `phy_init`, `factory`, `ota_0`, etc.), and carves them cleanly to `.bin` files via `--extract`.
- **Partition Table Integrity:** Verifies the ESP-IDF `0xEBEB` MD5 record and reports absent or invalid checksums.
- **ESP Image & Ghidra Memory Map Generator:** Parses `0xE9` image headers, identifies the target chip and architecture, decodes `esp_app_desc_t`, and reports DROM/IROM/IRAM addresses, file offsets, and permissions. `--ghidra-script` emits a Jython script that creates initialized memory blocks from the input dump.
- **ESP32 NVS Parser & Blob Dumper:** Parses 4096-byte NVS pages, 2-bit entry bitmaps, namespaces, integers (`u8`–`i64`), strings, legacy blobs, and versioned multi-page blobs using `BLOB_IDX` metadata. Deleted and incomplete entries are skipped.
- **Multiple Output Formats:** Terminal tables, `--json` for scripting, and `--markdown` ready to paste directly into CTF firmware writeups.

## 3. Demo

```console
$ espkit flash_dump.bin --extract ./parts --dump-nvs ./blobs
[+] Extracted 2 partition(s) to ./parts
[+] Dumped 1 NVS blob(s) to ./blobs
=== espkit :: flash_dump.bin (131,072 bytes) ===
  Partition Table : 0x8000
  Partition MD5   : valid (3cf6d37f25d529ceb34b85835efb130a)

[Partitions]
  Name           Type   Subtype    Offset     Size       Flags
  nvs            data   nvs        0x9000     0x3000     -
  factory        app    factory    0x10000    0x10000    -

[ESP Image: factory @ 0x10000]
  Chip / Arch : ESP32-C3 | RISC-V 32-bit little-endian (RV32IMC / Ghidra: RISCV:LE:32:default)
  Entry Point : 0x42000020 | Segments: 2
  ESP-IDF Hint: v5.3
  App Project   : sensor-node (2.4.1)
  App Build     : Dec 22 2026 12:34:56
  App IDF       : ESP-IDF v5.3
  ELF SHA-256   : 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
  Ghidra Memory Map:
    Block    Start Addr   Length     File Offset  Perms
    drom_0   0x3c030020   0x100      0x20         R
    irom_1   0x42000020   0x40       0x128        R + X

[NVS Entries (3)]
  vault.retries          (u32) = 3
  vault.mode             (str) = safe
  vault.blob             (blob, 57B) = 000102030405060708090a0b0c0d0e0f1011121314151617...
```

## 4. Architecture

```text
CLI (cli.py)
  ├── partitions.py -> ESP-IDF partition table detection, parsing & carving
  ├── image.py      -> 0xE9 image header & segment walking -> Ghidra Memory Map
  ├── nvs.py        -> 4 KB NVS page/bitmap parser & blob dumper
  └── formatter.py  -> Terminal, JSON, and Markdown report rendering
```

## 5. Installation

Requires **Python 3.9+** (zero external dependencies).

```bash
git clone https://github.com/gmozzff/espkit.git
cd espkit
pip install -e .
```

Or run directly without installing:

```bash
PYTHONPATH=src python3 -m espkit flash_dump.bin
```

## 6. Usage

```bash
espkit [OPTIONS] <file>
```

| Flag | Description |
| :--- | :--- |
| `--table-offset HEX` | Explicit partition table offset (e.g. `0x8000`) |
| `--extract DIR` | Carve all partitions to `<name>.bin` inside `DIR` |
| `--dump-nvs DIR` | Dump all NVS blob entries to `<ns>_<key>.bin` inside `DIR` |
| `--ghidra-script PATH` | Write a Ghidra Jython memory-map script for DROM/IROM/IRAM segments |
| `--json` | Output structured JSON |
| `--markdown` | Output Markdown tables for CTF writeups |
| `-o, --output PATH` | Save report to file |
| `-V, --version` | Print version |

## 7. Examples

Extract partitions and dump all NVS blobs from a 4 MB flash dump:

```bash
espkit dump.bin --extract ./extracted --dump-nvs ./nvs_blobs
```

Generate a Markdown writeup section with the Ghidra Memory Map table:

```bash
espkit dump.bin --markdown -o firmware_triage.md
```

Write a Ghidra script for the detected app image segments:

```bash
espkit dump.bin --ghidra-script map_firmware.py
```

Run `map_firmware.py` from Ghidra's Script Manager. It reads the source dump path embedded by `espkit` and creates initialized memory blocks at the detected load addresses.

Inspect a standalone `nvs.bin` or `app.bin` directly:

```bash
espkit nvs.bin --json
espkit app.bin
```

## 8. Configuration

No configuration files or environment variables are required.

## 9. Testing

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## 10. Roadmap

- [ ] Add optional checksum validation for NVS entries and page headers.
- [ ] Add sample firmware fixtures with redistribution-compatible licenses.
- [ ] Add parser performance benchmarks for multi-megabyte flash dumps.

## 11. Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## 12. Security

See [SECURITY.md](SECURITY.md).

## 13. License

Released under the [MIT License](LICENSE).
