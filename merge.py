"""
merge.py — combine every per-capture flow CSV into one dataset.

Picks up every data/*_flows.csv (whatever flows.py wrote), so adding a
new capture needs no edit here. Writes data/combined_flows.csv.

Two details worth knowing:
  - combined_flows.csv and balanced_flows.csv also end in "_flows.csv",
    so they are explicitly skipped, otherwise each run would merge the
    previous output back into itself and duplicate every row.
  - Every value (and header name) is stripped of whitespace, so files
    saved with Windows CRLF line endings don't leave a stray "\\r" in
    the label column.
"""

import csv
import glob
import os

DATA_DIR = "data"
OUTPUT_NAME = "combined_flows.csv"
SKIP = {OUTPUT_NAME, "balanced_flows.csv"}


def find_flow_files(data_dir=DATA_DIR):
    paths = sorted(glob.glob(os.path.join(data_dir, "*_flows.csv")))
    return [p for p in paths if os.path.basename(p) not in SKIP]


def merge_flow_files(data_dir=DATA_DIR, out_path=None):
    """Merge every flow CSV in data_dir into out_path. Returns the number of
    rows written. Files whose header differs from the first file's are
    skipped with a warning rather than mixed in with missing columns."""
    out_path = out_path or os.path.join(data_dir, OUTPUT_NAME)
    fieldnames = None
    all_rows = []

    for filename in find_flow_files(data_dir):
        with open(filename, newline="") as f:
            reader = csv.DictReader(f)
            header = [h.strip() for h in reader.fieldnames or []]
            if fieldnames is None:
                fieldnames = header
            elif header != fieldnames:
                print(f"Skipped {filename}: columns {header} differ from {fieldnames} "
                      f"(re-extract it with the current flows.py)")
                continue
            count = 0
            for row in reader:
                all_rows.append({k.strip(): v.strip() for k, v in row.items()})
                count += 1
        print(f"Read {filename}: {count} rows")

    if fieldnames is None:
        print(f"No *_flows.csv files found in {data_dir}/ — run flows.py first.")
        return 0

    with open(out_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in all_rows:
            writer.writerow(row)

    print(f"\nWrote {len(all_rows)} rows to {out_path}")
    return len(all_rows)


if __name__ == "__main__":
    merge_flow_files()
