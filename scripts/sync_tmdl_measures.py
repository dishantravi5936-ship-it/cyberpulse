"""Restore TMDL column blocks from backup if needed and insert the 23 DAX measures cleanly."""

from __future__ import annotations

import re
from pathlib import Path
from scripts.apply_model_via_mcp import MEASURES

TABLES_DIR = Path(r"d:\cyberpulse\powerbi\CyberPulse_Working.SemanticModel\definition\tables")
BACKUP_DIR = Path(r"d:\cyberpulse\sandbox\CyberPulse_V2_backup\CyberPulse_Working.SemanticModel\definition\tables")


def _strip_measures(text: str) -> str:
    # Remove any `\tmeasure '...' = ...` blocks up to the next `\tcolumn ` or `\tpartition `
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    skip = False
    for line in lines:
        if line.startswith("\tmeasure "):
            skip = True
            continue
        if skip and (line.startswith("\tcolumn ") or line.startswith("\tpartition ")):
            skip = False
        if not skip:
            out.append(line)
    return "".join(out)


def main() -> None:
    # First restore original 5 table files from backup if they lost columns
    for fname in [
        "public vw_ioc_daily_trend.tmdl",
        "public vw_kev_vulnerability_summary.tmdl",
        "public vw_live_ioc_overview.tmdl",
        "public vw_pipeline_health_latest.tmdl",
        "public vw_unique_indicators.tmdl",
    ]:
        target = TABLES_DIR / fname
        backup = BACKUP_DIR / fname
        if "\tcolumn " not in target.read_text(encoding="utf-8") and backup.exists():
            # CyberPulse_V2_backup might already have had 0 columns if backed up after sync; check CyberPulse_Working_backup!
            alt_backup = Path(r"d:\cyberpulse\sandbox\CyberPulse_Working_backup.SemanticModel\definition\tables") / fname
            src = backup if "\tcolumn " in backup.read_text(encoding="utf-8") else alt_backup
            if src.exists() and "\tcolumn " in src.read_text(encoding="utf-8"):
                target.write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
                print(f"Restored columns for {fname} from {src.parent.parent.parent.name}")

    by_table: dict[str, list[tuple[str, str, str | None, str | None]]] = {}
    for item in MEASURES:
        tbl, name, expr, fmt = item[0], item[1], item[2], item[3]
        data_cat = item[4] if len(item) > 4 else None
        by_table.setdefault(tbl, []).append((name, expr, fmt, data_cat))

    for tbl, items in by_table.items():
        tmdl_path = TABLES_DIR / f"{tbl}.tmdl"
        text = _strip_measures(tmdl_path.read_text(encoding="utf-8"))

        measure_blocks = []
        for idx, (name, expr, fmt, data_cat) in enumerate(items, start=1):
            block = [f"\tmeasure '{name}' = {expr}"]
            if fmt:
                block.append(f"\t\tformatString: {fmt}")
            if data_cat:
                block.append(f"\t\tdataCategory: {data_cat}")
            block.append(f"\t\tlineageTag: 9f100001-0000-4000-8000-{idx:012d}")
            measure_blocks.append("\n".join(block))

        measures_str = "\n\n" + "\n\n".join(measure_blocks) + "\n"
        part_pos = text.find("\n\tpartition ")
        if part_pos != -1:
            new_text = text[:part_pos].rstrip() + measures_str + text[part_pos:]
        else:
            new_text = text.rstrip() + measures_str

        tmdl_path.write_text(new_text, encoding="utf-8")
        cols = len(re.findall(r"^\tcolumn ", new_text, flags=re.MULTILINE))
        print(f"Updated {tmdl_path.name}: {cols} columns, {len(items)} measures")


if __name__ == "__main__":
    main()
