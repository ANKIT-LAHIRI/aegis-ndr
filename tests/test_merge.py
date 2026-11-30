"""Tests for merge.py: glob-based merging of data/*_flows.csv."""

import csv

import merge

HEADER = "endpoints,proto,packets,bytes,duration,syns,label"


def write(path, lines, crlf=False):
    end = "\r\n" if crlf else "\n"
    path.write_text(end.join(lines) + end, newline="")


def read_rows(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def test_merges_every_flow_file_and_strips_crlf(tmp_path):
    write(tmp_path / "attack_flows.csv", [HEADER, "a <-> b,TCP,20,4000,2.5,1,attack"])
    write(tmp_path / "normal_flows.csv", [HEADER, "c <-> d,TCP,2000,280000,100.0,1,normal"], crlf=True)

    n = merge.merge_flow_files(str(tmp_path))

    rows = read_rows(tmp_path / "combined_flows.csv")
    assert n == 2
    assert sorted(r["label"] for r in rows) == ["attack", "normal"]   # no stray "\r"


def test_does_not_merge_its_own_output(tmp_path):
    write(tmp_path / "attack_flows.csv", [HEADER, "a <-> b,TCP,20,4000,2.5,1,attack"])
    merge.merge_flow_files(str(tmp_path))
    write(tmp_path / "balanced_flows.csv", [HEADER, "a <-> b,TCP,20,4000,2.5,1,attack"])

    # second run must not pick up combined_flows.csv or balanced_flows.csv
    assert merge.merge_flow_files(str(tmp_path)) == 1


def test_skips_file_with_different_columns(tmp_path):
    write(tmp_path / "attack_flows.csv", [HEADER, "a <-> b,TCP,20,4000,2.5,1,attack"])
    write(tmp_path / "zold_flows.csv", ["endpoints,packets,label", "x <-> y,3,background"])

    assert merge.merge_flow_files(str(tmp_path)) == 1
