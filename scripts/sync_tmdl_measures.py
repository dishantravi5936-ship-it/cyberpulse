"""Restore TMDL column blocks from backup if needed and insert the 23 DAX measures cleanly."""

from __future__ import annotations

import re
import uuid
from pathlib import Path
from scripts.apply_model_via_mcp import MEASURES

TABLES_DIR = Path(r"d:\cyberpulse\powerbi\CyberPulse_Working.SemanticModel\definition\tables")
BACKUP_DIR = Path(r"d:\cyberpulse\sandbox\CyberPulse_V2_backup\CyberPulse_Working.SemanticModel\definition\tables")
LINEAGE_TAG_RE = re.compile(r"^\s*lineageTag:\s*(\S+)")
MEASURE_NAME_RE = re.compile(r"^\tmeasure '([^']+)' =")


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


def _read_lineage_tags() -> tuple[dict[tuple[str, str], str], set[str]]:
    measure_tags: dict[tuple[str, str], str] = {}
    non_measure_tags: set[str] = set()

    for path in TABLES_DIR.glob("*.tmdl"):
        current_measure: str | None = None
        for line in path.read_text(encoding="utf-8").splitlines():
            measure_match = MEASURE_NAME_RE.match(line)
            if measure_match:
                current_measure = measure_match.group(1)
                continue
            if line.startswith(("\tcolumn ", "\tpartition ")):
                current_measure = None

            tag_match = LINEAGE_TAG_RE.match(line)
            if not tag_match:
                continue
            tag = tag_match.group(1)
            if current_measure is None:
                non_measure_tags.add(tag)
            else:
                measure_tags[(path.stem, current_measure)] = tag

    return measure_tags, non_measure_tags


def _new_lineage_tag(table: str, measure: str, used_tags: set[str]) -> str:
    seed = f"CyberPulse:{table}:{measure}"
    suffix = 0
    while True:
        identity = seed if suffix == 0 else f"{seed}:{suffix}"
        tag = str(uuid.uuid5(uuid.NAMESPACE_URL, identity))
        if tag not in used_tags:
            return tag
        suffix += 1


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

    existing_measure_tags, used_lineage_tags = _read_lineage_tags()
    generated_tables = set(by_table)
    used_lineage_tags.update(
        tag
        for (table_name, _), tag in existing_measure_tags.items()
        if table_name not in generated_tables
    )

    for tbl, items in by_table.items():
        tmdl_path = TABLES_DIR / f"{tbl}.tmdl"
        original_text = tmdl_path.read_text(encoding="utf-8")
        existing_tags = {
            name: tag
            for (table_name, name), tag in existing_measure_tags.items()
            if table_name == tbl
        }
        text = _strip_measures(original_text)

        measure_blocks = []
        for name, expr, fmt, data_cat in items:
            block = [f"\tmeasure '{name}' = {expr}"]
            if fmt:
                block.append(f"\t\tformatString: {fmt}")
            if data_cat:
                block.append(f"\t\tdataCategory: {data_cat}")
            tag = existing_tags.get(name)
            if tag is None or tag in used_lineage_tags:
                tag = _new_lineage_tag(tbl, name, used_lineage_tags)
            used_lineage_tags.add(tag)
            block.append(f"\t\tlineageTag: {tag}")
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
