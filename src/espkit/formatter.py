"""Terminal, JSON, and Markdown formatters for espkit analysis reports."""

from __future__ import annotations

import json

from .models import FlashAnalysisReport


def format_terminal(report: FlashAnalysisReport) -> str:
    lines: list[str] = [
        f"=== espkit :: {report.path} ({report.file_size:,} bytes) ===",
    ]
    if report.partition_table_offset is not None:
        lines.append(f"  Partition Table : {hex(report.partition_table_offset)}")
    else:
        lines.append("  Partition Table : Not found (standalone image or custom offset)")
    if report.partition_table_md5 is None:
        lines.append("  Partition MD5   : Not present")
    else:
        status = "valid" if report.partition_table_md5_valid else "INVALID"
        lines.append(f"  Partition MD5   : {status} ({report.partition_table_md5})")

    if report.partitions:
        lines.append("")
        lines.append("[Partitions]")
        lines.append(f"  {'Name':<14} {'Type':<6} {'Subtype':<10} {'Offset':<10} {'Size':<10} {'Flags'}")
        for p in report.partitions:
            flag_str = "encrypted" if (p.flags & 0x1) else "-"
            lines.append(
                f"  {p.name:<14} {p.ptype_name:<6} {p.subtype_name:<10} {hex(p.offset):<10} {hex(p.size):<10} {flag_str}"
            )

    for part_name, img in report.app_images:
        lines.append("")
        lines.append(f"[ESP Image: {part_name} @ {hex(img.base_offset)}]")
        lines.append(f"  Chip / Arch : {img.chip_name} | {img.arch_hint}")
        lines.append(f"  Entry Point : {hex(img.entry_point)} | Segments: {img.segment_count}")
        if img.idf_version_hint:
            lines.append(f"  ESP-IDF Hint: {img.idf_version_hint}")
        if img.app_desc:
            lines.append(f"  App Project   : {img.app_desc.project_name} ({img.app_desc.version})")
            lines.append(f"  App Build     : {img.app_desc.compile_date} {img.app_desc.compile_time}")
            lines.append(f"  App IDF       : {img.app_desc.idf_version}")
            lines.append(f"  ELF SHA-256   : {img.app_desc.elf_sha256}")
        if img.segments:
            lines.append("  Ghidra Memory Map:")
            lines.append(f"    {'Block':<8} {'Start Addr':<12} {'Length':<10} {'File Offset':<12} {'Perms'}")
            for seg in img.segments:
                block_name = f"{seg.region_guess}_{seg.index}"
                lines.append(
                    f"    {block_name:<8} {hex(seg.load_addr):<12} {hex(seg.size):<10} {hex(seg.file_offset):<12} {seg.permissions}"
                )

    if report.nvs_entries:
        lines.append("")
        lines.append(f"[NVS Entries ({len(report.nvs_entries)})]")
        for e in report.nvs_entries:
            if e.value_type == "blob":
                preview = e.raw_bytes[:24].hex() + ("..." if len(e.raw_bytes) > 24 else "")
                lines.append(f"  {e.namespace}.{e.key:<16} (blob, {len(e.raw_bytes)}B) = {preview}")
            else:
                lines.append(f"  {e.namespace}.{e.key:<16} ({e.value_type}) = {e.value}")

    return "\n".join(lines)


def format_markdown(report: FlashAnalysisReport) -> str:
    lines: list[str] = [
        f"## ESP32 Firmware Triage: `{report.path}`",
        "",
        f"- **File Size:** {report.file_size:,} bytes",
        f"- **Partition Table Offset:** `{hex(report.partition_table_offset) if report.partition_table_offset is not None else 'Not found'}`",
    ]
    if report.partition_table_md5 is None:
        lines.append("- **Partition Table MD5:** Not present")
    else:
        status = "valid" if report.partition_table_md5_valid else "invalid"
        lines.append(f"- **Partition Table MD5:** `{status}` (`{report.partition_table_md5}`)")

    if report.partitions:
        lines.extend(
            [
                "",
                "### Partition Table",
                "",
                "| Name | Type | Subtype | Offset | Size |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for p in report.partitions:
            lines.append(
                f"| `{p.name}` | {p.ptype_name} | {p.subtype_name} | `{hex(p.offset)}` | `{hex(p.size)}` |"
            )

    for part_name, img in report.app_images:
        lines.extend(
            [
                "",
                f"### Ghidra Memory Map (`{part_name}` — {img.chip_name})",
                "",
                f"- **Architecture:** {img.arch_hint}",
                f"- **Entry Point:** `{hex(img.entry_point)}`",
            ]
        )
        if img.app_desc:
            lines.extend(
                [
                    f"- **Project:** `{img.app_desc.project_name}` (`{img.app_desc.version}`)",
                    f"- **Build:** `{img.app_desc.compile_date} {img.app_desc.compile_time}`",
                    f"- **ESP-IDF:** `{img.app_desc.idf_version}`",
                    f"- **ELF SHA-256:** `{img.app_desc.elf_sha256}`",
                ]
            )
        lines.extend(
            [
                "",
                "| Block | Start Address | Length | File Offset | Permissions |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for seg in img.segments:
            lines.append(
                f"| `{seg.region_guess}_{seg.index}` | `{hex(seg.load_addr)}` | `{hex(seg.size)}` | `{hex(seg.file_offset)}` | {seg.permissions} |"
            )

    if report.nvs_entries:
        lines.extend(
            [
                "",
                "### NVS Entries",
                "",
                "| Namespace | Key | Type | Value / Preview |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for e in report.nvs_entries:
            if e.value_type == "blob":
                preview = f"`{e.raw_bytes[:16].hex()}{'...' if len(e.raw_bytes) > 16 else ''}` ({len(e.raw_bytes)} bytes)"
            else:
                preview = f"`{e.value}`"
            lines.append(f"| `{e.namespace}` | `{e.key}` | `{e.value_type}` | {preview} |")

    return "\n".join(lines)


def format_json(report: FlashAnalysisReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
