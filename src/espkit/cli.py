"""Command-line interface and analysis orchestration for espkit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence, Union

from . import __version__
from .formatter import format_json, format_markdown, format_terminal
from .ghidra import render_ghidra_script
from .image import ESPImageError, parse_esp_image
from .models import ESPImageInfo, FlashAnalysisReport, NVSEntry
from .nvs import dump_nvs_blobs, parse_nvs_partition
from .partitions import extract_partitions, find_and_parse_partitions, verify_partition_table_md5


def analyze_flash_file(
    path: Union[str, Path],
    *,
    table_offset: Optional[int] = None,
) -> tuple[bytes, FlashAnalysisReport]:
    """Read and analyze an ESP32 flash dump or standalone app/NVS binary."""
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")
    if file_path.is_dir():
        raise IsADirectoryError(f"Path is a directory, not a binary file: {file_path}")

    data = file_path.read_bytes()
    pt_offset, partitions = find_and_parse_partitions(data, table_offset=table_offset)
    table_md5, table_md5_valid = (
        verify_partition_table_md5(data, pt_offset) if pt_offset is not None else (None, None)
    )

    app_images: list[tuple[str, ESPImageInfo]] = []
    nvs_entries: list[NVSEntry] = []

    if partitions:
        for part in partitions:
            if part.offset >= len(data) or part.size <= 0:
                continue
            chunk = data[part.offset : min(len(data), part.offset + part.size)]
            if part.ptype_name == "app":
                try:
                    img = parse_esp_image(chunk, base_offset=0)
                    # Record original flash offset in base_offset while keeping segment file_offset relative to app.bin
                    app_images.append(
                        (
                            part.name,
                            ESPImageInfo(
                                base_offset=part.offset,
                                chip_id=img.chip_id,
                                chip_name=img.chip_name,
                                arch_hint=img.arch_hint,
                                entry_point=img.entry_point,
                                segment_count=img.segment_count,
                                spi_mode=img.spi_mode,
                                segments=img.segments,
                                idf_version_hint=img.idf_version_hint,
                                app_desc=img.app_desc,
                            ),
                        )
                    )
                except ESPImageError:
                    pass
            elif part.subtype_name == "nvs":
                nvs_entries.extend(parse_nvs_partition(chunk))
    else:
        # Standalone ESP image or standalone NVS partition
        try:
            img = parse_esp_image(data, base_offset=0)
            app_images.append(("standalone", img))
        except ESPImageError:
            nvs_entries.extend(parse_nvs_partition(data))

    report = FlashAnalysisReport(
        path=str(file_path),
        file_size=len(data),
        partition_table_offset=pt_offset,
        partitions=partitions,
        app_images=app_images,
        nvs_entries=nvs_entries,
        partition_table_md5=table_md5,
        partition_table_md5_valid=table_md5_valid,
    )
    return data, report


def _parse_int_auto(val: str) -> int:
    return int(val, 0)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="espkit",
        description="Zero-dependency ESP32/ESP32-C3 flash dump, partition, Ghidra memory-map & NVS analyzer.",
    )
    parser.add_argument("file", help="Path to ESP32 flash dump, app.bin, or nvs.bin.")
    parser.add_argument(
        "--table-offset",
        type=_parse_int_auto,
        default=None,
        help="Explicit partition table offset (e.g. 0x8000). Auto-detected by default.",
    )
    parser.add_argument("--json", action="store_true", help="Output analysis report as JSON.")
    parser.add_argument("--markdown", action="store_true", help="Output Markdown report for CTF writeups.")
    parser.add_argument("--extract", type=str, default=None, help="Directory to extract carved partitions (.bin).")
    parser.add_argument("--dump-nvs", type=str, default=None, help="Directory to dump NVS blob entries (.bin).")
    parser.add_argument(
        "--ghidra-script",
        type=str,
        default=None,
        metavar="PATH",
        help="Write a Ghidra Jython script that maps detected DROM/IROM/IRAM segments.",
    )
    parser.add_argument("-o", "--output", type=str, default=None, help="Write report output to a file.")
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.json and args.markdown:
        print("Error: --json and --markdown cannot be used together.", file=sys.stderr)
        return 2

    try:
        data, report = analyze_flash_file(args.file, table_offset=args.table_offset)
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.extract and report.partitions:
        written = extract_partitions(data, report.partitions, args.extract)
        print(f"[+] Extracted {len(written)} partition(s) to {args.extract}", file=sys.stderr)

    if args.dump_nvs and report.nvs_entries:
        written_blobs = dump_nvs_blobs(report.nvs_entries, args.dump_nvs)
        print(f"[+] Dumped {len(written_blobs)} NVS blob(s) to {args.dump_nvs}", file=sys.stderr)

    if args.ghidra_script:
        try:
            script_path = Path(args.ghidra_script)
            script_path.write_text(render_ghidra_script(args.file, report), encoding="utf-8")
        except OSError as exc:
            print(f"Error writing Ghidra script '{args.ghidra_script}': {exc}", file=sys.stderr)
            return 1

    if args.json:
        rendered = format_json(report)
    elif args.markdown:
        rendered = format_markdown(report)
    else:
        rendered = format_terminal(report)

    if args.output:
        try:
            Path(args.output).write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"Error writing output file '{args.output}': {exc}", file=sys.stderr)
            return 1
    else:
        print(rendered)

    return 0
