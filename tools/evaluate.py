"""Measure EmailSentry's accuracy on labeled emails.

Put emails (.eml or .txt) in two folders and run:

    python tools/evaluate.py                     # uses eval/safe and eval/phishing
    python tools/evaluate.py samples/eval        # the small fictional starter set
    python tools/evaluate.py --threshold 60      # count only "high" as flagged

An email counts as "flagged" when its score is at or above the threshold
(default 25, the start of "Review before trusting").
"""
from __future__ import annotations
import argparse
from collections import Counter
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from analyzers import analyze_email  # noqa: E402

LABELS = ("safe", "phishing")


def load(folder: Path) -> list[tuple[str, Path]]:
    items = []
    for label in LABELS:
        directory = folder / label
        if directory.is_dir():
            items += [(label, path) for path in sorted(directory.iterdir())
                      if path.suffix.lower() in {".eml", ".txt"}]
    return items


def rate(numerator: int, denominator: int) -> str:
    return f"{numerator / denominator:6.1%}" if denominator else "   n/a"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folder", nargs="?", default=str(ROOT / "eval"), help="folder containing safe/ and phishing/")
    parser.add_argument("--threshold", type=int, default=25, help="score at or above which an email counts as flagged")
    args = parser.parse_args()

    folder = Path(args.folder)
    items = load(folder)
    if not items:
        print(f"No .eml or .txt files found in {folder / 'safe'} or {folder / 'phishing'}.")
        return 1

    results, rule_hits = [], {label: Counter() for label in LABELS}
    for label, path in items:
        try:
            report = analyze_email(path.read_bytes(), source=path.name)
        except ValueError as exc:
            print(f"  skipped {path.name}: {exc}")
            continue
        flagged = report["score"] >= args.threshold
        results.append((label, path.name, report["score"], flagged, report))
        rule_hits[label].update(f["id"] for f in report["findings"])

    phishing = [r for r in results if r[0] == "phishing"]
    safe = [r for r in results if r[0] == "safe"]
    caught = sum(r[3] for r in phishing)
    false_alarms = sum(r[3] for r in safe)
    flagged_total = caught + false_alarms
    correct = caught + (len(safe) - false_alarms)

    print(f"\nEmailSentry accuracy - {folder}  (flagged = score >= {args.threshold})")
    print("=" * 64)
    print(f"Emails tested:       {len(results)}  ({len(phishing)} phishing, {len(safe)} safe)")
    print(f"Detection rate:      {rate(caught, len(phishing))}  phishing emails flagged ({caught}/{len(phishing)})")
    print(f"False alarm rate:    {rate(false_alarms, len(safe))}  safe emails flagged ({false_alarms}/{len(safe)})")
    print(f"Precision:           {rate(caught, flagged_total)}  of flagged emails that were phishing")
    print(f"Overall accuracy:    {rate(correct, len(results))}")

    print("\nRules triggered          phishing   safe")
    for rule in sorted(set(rule_hits["phishing"]) | set(rule_hits["safe"])):
        print(f"  {rule:24} {rule_hits['phishing'][rule]:8} {rule_hits['safe'][rule]:6}")

    missed = [r for r in phishing if not r[3]]
    wrong = [r for r in safe if r[3]]
    for title, rows in (("Missed phishing (scored too low)", missed), ("False alarms (safe but flagged)", wrong)):
        if rows:
            print(f"\n{title}:")
            for _, name, score, _, report in sorted(rows, key=lambda r: r[2]):
                rules = ", ".join(f"{f['id']}+{f['weight']}" for f in report["findings"]) or "no rules matched"
                print(f"  {score:3}  {name}  [{rules}]")
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
