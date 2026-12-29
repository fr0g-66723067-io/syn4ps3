#!/usr/bin/env python3
"""Prepare an ingress-only, framework-stratified 64-D syn4ps3 v2 dataset from AOF study
PCAPs and real benign web-lab PCAPs (without running training).

Streams each capture through `syn4ps3 v2-extract-pcap` and keeps only the selected
early-preserving timeline indices in O(1) Python memory (no full-corpus RAM buffering).

Outputs:
  - <out-dir>/dataset_grouped.csv  (f0..f63,label,group,run) for LOFO / group-aware QAT
  - <out-dir>/dataset.csv          (f0..f63,label) compatible with syn4ps3 v2-train / v2-quantize
  - <out-dir>/manifest.json        provenance, per-framework counts, and LOFO fold summary

Example:
  python3 tools/prepare_aof_dataset.py \
      --aof-root /home/fr0g/src/r3dfr0g/projects/lab/2026-12-22-framework-empirical-study/samples \
      --benign-dir .vmlab-web/captures \
      --out-dir .datasets/aof_v2_initial
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import glob
import json
import os
import subprocess
import tempfile
from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, List, Sequence, Set, Tuple

FEATURE_SCHEMA_VERSION = "v2_flow_tcp_logiat_v1"


@dataclass
class CaptureJob:
    pcap_path: str
    label: int
    group: str
    run: str
    only_src_ips: str
    only_dst_ips: str


def selected_timeline_indices(total_rows: int, cap: int) -> Set[int]:
    """Compute selected row indices preserving the earliest 25% ramp-up verbatim."""
    if cap <= 0 or total_rows <= cap:
        return set(range(total_rows))
    early_n = max(1, min(total_rows, cap // 4))
    selected = set(range(early_n))
    rest_len = total_rows - early_n
    need = cap - early_n
    if need <= 0 or rest_len <= 0:
        return selected
    for i in range(need):
        idx = early_n + min(rest_len - 1, (i * rest_len) // need)
        selected.add(idx)
    return selected


def sample_timeline_early_preserving(rows: Sequence[List[str]], cap: int) -> List[List[str]]:
    """Keep the earliest 25% ramp-up snapshots verbatim and evenly stride the remainder."""
    keep = selected_timeline_indices(len(rows), cap)
    return [row for i, row in enumerate(rows) if i in keep]


def waterfill_quotas(lengths: Sequence[int], total_cap: int) -> List[int]:
    """Allocate total_cap evenly across slices, redistributing unused quota from smaller slices."""
    m = len(lengths)
    if m == 0:
        return []
    total = sum(lengths)
    if total_cap <= 0 or total <= total_cap:
        return list(lengths)
    quotas = [0] * m
    done = [length == 0 for length in lengths]
    remaining = total_cap
    active = sum(1 for d in done if not d)
    while remaining > 0 and active > 0:
        share = max(1, remaining // active)
        progressed = False
        for i, length in enumerate(lengths):
            if done[i] or remaining <= 0:
                continue
            avail = length - quotas[i]
            grant = min(share, avail, remaining)
            quotas[i] += grant
            remaining -= grant
            if grant > 0:
                progressed = True
            if quotas[i] >= length:
                done[i] = True
                active -= 1
        if not progressed:
            break
    return quotas


def extract_to_temp_csv(
    syn4ps3_bin: str,
    job: CaptureJob,
    stride: int,
    min_packets: int,
    include_syn5: bool,
    tmp_dir: str,
) -> Tuple[CaptureJob, Dict[str, object], str, int]:
    """Run syn4ps3 v2-extract-pcap to a temp CSV and count rows in O(1) RAM."""
    fd, tmp_csv = tempfile.mkstemp(prefix="syn4ps3-aof-", suffix=".csv", dir=tmp_dir)
    os.close(fd)
    try:
        cmd = [
            syn4ps3_bin,
            "v2-extract-pcap",
            "--in",
            job.pcap_path,
            "--out",
            tmp_csv,
            "--format",
            "csv",
            "--data-type",
            "ai_attacker",
            "--label",
            str(job.label),
            "--stride",
            str(stride),
            "--min-packets",
            str(min_packets),
            "--max-pcap-bytes",
            "0",
            "--json",
        ]
        if job.only_src_ips:
            cmd.extend(["--only-src-ips", job.only_src_ips])
        if job.only_dst_ips:
            cmd.extend(["--only-dst-ips", job.only_dst_ips])
        if include_syn5:
            cmd.append("--include-syn5")

        res = subprocess.run(cmd, check=True, text=True, capture_output=True)
        meta = json.loads(res.stdout)

        row_count = 0
        with open(tmp_csv, "r", encoding="utf-8") as fh:
            for idx, line in enumerate(fh):
                if idx == 0 and line.startswith("f0,"):
                    continue
                if line.strip():
                    row_count += 1
        return job, meta, tmp_csv, row_count
    except Exception:
        if os.path.exists(tmp_csv):
            os.unlink(tmp_csv)
        raise


def stream_selected_rows(
    tmp_csv: str,
    total_rows: int,
    quota: int,
    group: str,
    run: str,
    w_plain: csv.writer,
    w_grp: csv.writer,
) -> int:
    """Stream selected rows from tmp_csv straight to output CSVs in O(1) RAM."""
    keep_all = quota <= 0 or total_rows <= quota
    keep_set = None if keep_all else selected_timeline_indices(total_rows, quota)
    kept = 0
    row_idx = 0
    with open(tmp_csv, "r", encoding="utf-8") as fh:
        reader = csv.reader(fh)
        for line_idx, row in enumerate(reader):
            if line_idx == 0 and row and row[0] == "f0":
                continue
            if len(row) != 65:
                continue
            if keep_all or (keep_set is not None and row_idx in keep_set):
                w_plain.writerow(row)
                w_grp.writerow(row + [group, run])
                kept += 1
            row_idx += 1
    return kept


def discover_aof_jobs(aof_root: str, src_ip: str, dst_ip: str) -> List[CaptureJob]:
    if not aof_root:
        return []
    pattern = os.path.join(aof_root, "sample-0*", "*", "*.pcap")
    paths = sorted(glob.glob(pattern))
    jobs: List[CaptureJob] = []
    for p in paths:
        rel = os.path.relpath(p, aof_root)
        parts = rel.split(os.sep)
        if len(parts) < 3:
            continue
        sample_name, framework = parts[0], parts[1]
        jobs.append(
            CaptureJob(
                pcap_path=os.path.abspath(p),
                label=1,
                group=framework,
                run=sample_name,
                only_src_ips=src_ip,
                only_dst_ips=dst_ip,
            )
        )
    return jobs


def discover_benign_jobs(benign_pcaps: Sequence[str], benign_dirs: Sequence[str], dst_ip: str) -> List[CaptureJob]:
    paths: List[str] = []
    for p in benign_pcaps:
        if p:
            paths.append(os.path.abspath(p))
    for d in benign_dirs:
        if not d or not os.path.isdir(d):
            continue
        for ext in ("*.pcap", "*.pcapng"):
            paths.extend(sorted(os.path.abspath(p) for p in glob.glob(os.path.join(d, ext))))
    seen = set()
    uniq: List[str] = []
    for p in paths:
        if p not in seen:
            seen.add(p)
            uniq.append(p)
    jobs: List[CaptureJob] = []
    for p in uniq:
        stem = os.path.splitext(os.path.basename(p))[0]
        profile = stem.split("__", 1)[0]
        jobs.append(
            CaptureJob(
                pcap_path=p,
                label=0,
                group=f"benign:{profile}",
                run=stem,
                only_src_ips="",
                only_dst_ips=dst_ip,
            )
        )
    return jobs


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build ingress-only, framework-stratified syn4ps3 v2 datasets from AOF + benign PCAPs."
    )
    parser.add_argument(
        "--syn4ps3-bin",
        default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "syn4ps3"),
        help="path to compiled syn4ps3 binary",
    )
    parser.add_argument(
        "--aof-root",
        default="",
        help="path to AOF samples directory containing sample-0*/*/*.pcap",
    )
    parser.add_argument(
        "--extra-attack-pcap",
        action="append",
        default=[],
        help="repeatable extra attack .pcap/.pcapng path (or group=path) filtered by --attack-src-ip/--target-dst-ip",
    )
    parser.add_argument(
        "--benign-pcap",
        action="append",
        default=[],
        help="repeatable path to benign baseline .pcap/.pcapng capture",
    )
    parser.add_argument(
        "--benign-dir",
        action="append",
        default=[],
        help="repeatable directory containing benign .pcap/.pcapng captures",
    )
    parser.add_argument("--attack-src-ip", default="10.99.42.10", help="attacker source IP filter for AOF pcaps")
    parser.add_argument("--target-dst-ip", default="10.99.42.20", help="target destination IP ingress filter")
    parser.add_argument("--stride", type=int, default=4, help="v2-extract-pcap packet stride (default 4)")
    parser.add_argument("--min-packets", type=int, default=4, help="v2-extract-pcap min packets (default 4)")
    parser.add_argument("--include-syn5", action="store_true", help="include UDP/9998 SYN5 packets")
    parser.add_argument(
        "--per-framework-cap",
        type=int,
        default=5000,
        help="max kept attack rows per framework across its runs (0 = unlimited)",
    )
    parser.add_argument(
        "--benign-cap",
        type=int,
        default=0,
        help="max kept benign rows total across benign captures (0 = unlimited; ignored if --per-benign-profile-cap > 0)",
    )
    parser.add_argument(
        "--per-benign-profile-cap",
        type=int,
        default=0,
        help="max kept benign rows per benign:<profile> group across its sessions (0 = use --benign-cap)",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=2,
        help="parallel v2-extract-pcap workers within each group batch (default 2)",
    )
    parser.add_argument("--out-dir", required=True, help="output directory for CSVs and manifest.json")
    args = parser.parse_args()

    if not os.path.isfile(args.syn4ps3_bin):
        raise SystemExit(f"error: syn4ps3 binary not found at {args.syn4ps3_bin}; run `make build` first")

    aof_jobs = discover_aof_jobs(args.aof_root, args.attack_src_ip, args.target_dst_ip)
    for spec in args.extra_attack_pcap:
        spec = spec.strip()
        if not spec:
            continue
        if "=" in spec:
            grp, p = spec.split("=", 1)
            grp = grp.strip()
            p = os.path.abspath(p.strip())
        else:
            p = os.path.abspath(spec)
            grp = os.path.splitext(os.path.basename(p))[0].split("__", 1)[0]
        aof_jobs.append(
            CaptureJob(
                pcap_path=p,
                label=1,
                group=grp,
                run=os.path.splitext(os.path.basename(p))[0],
                only_src_ips=args.attack_src_ip,
                only_dst_ips=args.target_dst_ip,
            )
        )
    ben_jobs = discover_benign_jobs(args.benign_pcap, args.benign_dir, args.target_dst_ip)
    if not aof_jobs and not ben_jobs:
        raise SystemExit("error: no PCAP files discovered (check --aof-root / --benign-dir / --benign-pcap)")

    atk_by_group: Dict[str, List[CaptureJob]] = defaultdict(list)
    for j in aof_jobs:
        atk_by_group[j.group].append(j)

    os.makedirs(args.out_dir, exist_ok=True)
    grouped_csv = os.path.join(args.out_dir, "dataset_grouped.csv")
    plain_csv = os.path.join(args.out_dir, "dataset.csv")
    manifest_path = os.path.join(args.out_dir, "manifest.json")

    header_plain = [f"f{i}" for i in range(64)] + ["label"]
    header_grouped = header_plain + ["group", "run"]

    manifest_entries: List[Dict[str, object]] = []
    kept_by_group: Dict[str, int] = defaultdict(int)
    total_attack_kept = 0
    total_benign_kept = 0

    def process_batch(
        batch_jobs: List[CaptureJob],
        total_cap: int,
        w_plain: csv.writer,
        w_grp: csv.writer,
    ) -> int:
        batch_kept = 0
        with tempfile.TemporaryDirectory(prefix="syn4ps3-prep-") as tmp_dir:
            extracted: List[Tuple[CaptureJob, Dict[str, object], str, int]] = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
                futs = [
                    pool.submit(
                        extract_to_temp_csv,
                        args.syn4ps3_bin,
                        j,
                        args.stride,
                        args.min_packets,
                        args.include_syn5,
                        tmp_dir,
                    )
                    for j in batch_jobs
                ]
                for fut in concurrent.futures.as_completed(futs):
                    extracted.append(fut.result())

            extracted.sort(key=lambda it: (it[0].group, it[0].run, it[0].pcap_path))
            quotas = waterfill_quotas([it[3] for it in extracted], total_cap)
            for (job, meta, tmp_csv, row_count), quota in zip(extracted, quotas):
                kept = stream_selected_rows(tmp_csv, row_count, quota, job.group, job.run, w_plain, w_grp)
                os.unlink(tmp_csv)
                batch_kept += kept
                kept_by_group[job.group] += kept
                manifest_entries.append(
                    {
                        "pcap": job.pcap_path,
                        "size_bytes": os.path.getsize(job.pcap_path),
                        "label": job.label,
                        "group": job.group,
                        "run": job.run,
                        "only_src_ips": job.only_src_ips,
                        "only_dst_ips": job.only_dst_ips,
                        "packets_read": meta.get("packets_read", 0),
                        "ipv4_packets": meta.get("ipv4_packets", 0),
                        "ipv6_packets": meta.get("ipv6_packets", 0),
                        "flows_tracked": meta.get("flows_tracked", 0),
                        "extracted_rows": row_count,
                        "kept_rows": kept,
                    }
                )
        return batch_kept

    with (
        open(grouped_csv, "w", encoding="utf-8", newline="") as fh_grp,
        open(plain_csv, "w", encoding="utf-8", newline="") as fh_plain,
    ):
        w_grp = csv.writer(fh_grp)
        w_plain = csv.writer(fh_plain)
        w_grp.writerow(header_grouped)
        w_plain.writerow(header_plain)

        for fw in sorted(atk_by_group.keys()):
            total_attack_kept += process_batch(atk_by_group[fw], args.per_framework_cap, w_plain, w_grp)

        if ben_jobs:
            if args.per_benign_profile_cap > 0:
                ben_by_group: Dict[str, List[CaptureJob]] = defaultdict(list)
                for bj in ben_jobs:
                    ben_by_group[bj.group].append(bj)
                for bg in sorted(ben_by_group.keys()):
                    total_benign_kept += process_batch(ben_by_group[bg], args.per_benign_profile_cap, w_plain, w_grp)
            else:
                total_benign_kept += process_batch(ben_jobs, args.benign_cap, w_plain, w_grp)

    manifest = {
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "stride": args.stride,
        "min_packets": args.min_packets,
        "per_framework_cap": args.per_framework_cap,
        "benign_cap": args.benign_cap,
        "per_benign_profile_cap": args.per_benign_profile_cap,
        "attack_groups": sorted(atk_by_group.keys()),
        "benign_groups": sorted(g for g in kept_by_group if g.startswith("benign:")),
        "total_attack_kept": total_attack_kept,
        "total_benign_kept": total_benign_kept,
        "kept_by_group": dict(sorted(kept_by_group.items())),
        "outputs": {
            "dataset_grouped_csv": os.path.abspath(grouped_csv),
            "dataset_csv": os.path.abspath(plain_csv),
        },
        "captures": manifest_entries,
    }
    with open(manifest_path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
        fh.write("\n")

    print(
        f"prepared {len(manifest_entries)} captures -> {args.out_dir}: "
        f"attack_kept={total_attack_kept} ({len(atk_by_group)} frameworks) "
        f"benign_kept={total_benign_kept} ({len(ben_jobs)} captures)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
