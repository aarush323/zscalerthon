#!/usr/bin/env python3
"""Count the threat-model controls by status, from the one file that owns them.

`techspec/THREAT_MODEL.md` §3 gives every control of every threat a status in the threat row's **Status (per control)**
column, written as a control label followed by a bold marker, for example `P1 **built**` or `S2 **partial**`. Handwritten
totals in the docs drifted (132/13, 134/11, 126/145), so this script derives the numbers from the table instead: it
parses every `TM-xx` row, reads each control label with its marker, and prints the totals. The docs quote the output.

    python3 scripts/tm_counts.py            # print the totals
    python3 scripts/tm_counts.py --check    # also fail when a doc quotes a different number

No dependencies, so it runs in CI and on a bare checkout. Exit status 1 means the table is malformed (a control label
without a marker, a marker without a label, or a row whose declared controls do not match its statuses) or, with
--check, that a doc is out of date.
"""

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TABLE = ROOT / "techspec" / "THREAT_MODEL.md"

# One control label with its status marker, e.g. "P1 **built**", "S2 **not built**".
CONTROL = re.compile(r"\b([PS]\d+)\s*\*\*(built|partial|not built)\*\*")
# The control labels a threat declares in its Primary/Secondary columns, e.g. "**P1** `PROXY D8b`; **P2** ...".
DECLARED = re.compile(r"\*\*([PS]\d+)\*\*")
ROW = re.compile(r"^\|\s*\*\*(TM-\d+)\*\*\s*\|")
STATUSES = ("built", "partial", "not built")

# The columns of a §3 threat row, named for the errors this script prints.
ID, STATUS_COLUMN = 0, 9


def split_row(line):
    """Split a Markdown table row on unescaped pipes; escaped pipes (\\|) stay in the cell."""
    cells, cur, i = [], [], 0
    assert line.startswith("|"), line[:40]
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line) and line[i + 1] == "|":
            cur.append("|")
            i += 2
            continue
        if ch == "|":
            cells.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    cells.append("".join(cur))
    return cells[1:-1]  # drop the empty edges of the row


def parse(path=TABLE):
    """Return ({status: count}, [(threat_id, [control labels])], [error]) for the §3 catalogue."""
    rows, errors = [], []
    counts = dict.fromkeys(STATUSES, 0)
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not ROW.match(line):
            continue
        cells = split_row(line)
        if len(cells) <= STATUS_COLUMN:
            errors.append(f"{ROW.match(line).group(1)}: {len(cells)} columns, want more than {STATUS_COLUMN}")
            continue
        threat, status = cells[ID].strip(), cells[STATUS_COLUMN]
        found = CONTROL.findall(status)
        declared = sorted(DECLARED.findall(cells[7] + " " + cells[8]))
        labelled = sorted(label for label, _ in found)
        if not found:
            errors.append(f"{threat}: the status column names no control with a **built**/**partial** marker")
        if declared != labelled:
            errors.append(f"{threat}: declares {declared} but its status column covers {labelled}")
        if len(set(labelled)) != len(labelled):
            errors.append(f"{threat}: a control label appears twice in the status column")
        rows.append((threat, labelled))
        for _, state in found:
            counts[state] += 1
    if not rows:
        errors.append(f"{path}: no TM-xx rows found; the table format changed")
    return counts, rows, errors


def doc_claims():
    """Every place a doc quotes a control total, with the numbers it states.

    A claim is a phrase that names the catalogue total (145 today) and a count of built or partial controls. Both
    spellings used in the write-up are recognised: "132 of the 145 controls are built" and "132 built / 13 partial".
    """
    patterns = [
        # "132 of the 145 controls are built and tested; ... 13 are partial"
        re.compile(r"(\d+) of the (\d+) controls are built[^.]*?(?:(\d+) are partial|none is missing)?"),
        # "132 built / 145, 13 partial, 0 not built"
        re.compile(r"(\d+) built / (\d+),? (\d+) partial"),
        # "42 threats, 145 controls, 132 built / 13 partial / 0 missing"
        re.compile(r"(\d+) threats, (\d+) controls, (\d+) built / (\d+) partial"),
        # "already updated to 126/145 controls"
        re.compile(r"updated to (\d+)/(\d+) controls"),
        # "111 of 145 controls are built"
        re.compile(r"(\d+) of (\d+) controls are built"),
        # "111 controls tested" (SOC console tile)
        re.compile(r"(\d+) controls tested"),
        # "**Partial (13), by what is missing.**" and "**Not built (0).**"
        re.compile(r"\*\*Partial \((\d+)\)"),
        re.compile(r"\*\*Not built \((\d+)\)"),
    ]
    claims = []
    dirs = [ROOT, ROOT / "writeup", ROOT / "techspec", ROOT / "soc" / "web"]
    docs = [p for d in dirs for p in sorted(d.glob("*.md"))]
    docs += sorted((ROOT / "soc" / "web").glob("*.html"))
    for doc in docs:
        rel = doc.relative_to(ROOT)
        for num, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1):
            for pat in patterns:
                for m in pat.finditer(line):
                    claims.append((rel, num, m.group(0), [int(g) for g in m.groups() if g]))
    return claims


def main(argv=None):
    ap = argparse.ArgumentParser(description="Count the threat-model controls by status.")
    ap.add_argument("--check", action="store_true", help="fail when a doc quotes a number this script does not produce")
    args = ap.parse_args(argv)

    counts, rows, errors = parse()
    total = sum(counts.values())
    print(f"threats:  {len(rows)}")
    print(f"controls: {total}")
    for state in STATUSES:
        print(f"  {state:<10} {counts[state]}")
    for err in errors:
        print(f"error: {err}", file=sys.stderr)

    stale = 0
    if args.check:
        for rel, line, text, nums in doc_claims():
            want = {total, counts["built"], counts["partial"]}
            # A claim is consistent when every number it states is one of the true totals. "0" (not built) and a
            # threat count are checked separately: 42 threats, and 0 not-built controls.
            wrong = [n for n in nums if n not in want and n not in (counts["not built"], len(rows))]
            if wrong:
                stale += 1
                print(f"stale: {rel}:{line}: {text!r} -> {wrong} not in {sorted(want)}", file=sys.stderr)

    if errors or stale:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
