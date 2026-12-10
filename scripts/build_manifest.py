#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""汇总所有 metrics.json，产出可分析的清单。

输入：download-artifact 解出来的目录树，内含若干 metrics.json
输出：
  manifest.csv       一行一个 (制品, 类别)，列按 工具.格式.指标 展平，便于人看
  metrics_long.csv   一行一个 (制品, 类别, 工具, 格式, 指标, 值)，便于透视
  manifest.json      全量嵌套原始结构
  summary.md         人读摘要（每个制品一行，关键计数）
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path
from typing import Any

# 展平时只取这些块，避免把 cmd/stderr 塞进 CSV
BLOCKS = {
    "syft.cdx": ("syft", "cyclonedx"),
    "syft.spdx": ("syft", "spdx"),
    "trivy.cdx": ("trivy", "cyclonedx"),
    "trivy.vuln": ("trivy", "vuln"),
}


def load_meta(csv_path: Path) -> dict[str, dict[str, str]]:
    if not csv_path.exists():
        return {}
    with csv_path.open(encoding="utf-8-sig") as f:
        return {(r.get("id") or "").strip(): r for r in csv.DictReader(f)}


def flatten(m: dict[str, Any]) -> dict[str, Any]:
    row: dict[str, Any] = {
        "artifact_id": m.get("artifact_id"),
        "artifact_class": m.get("artifact_class"),
        "target_kind": m.get("target_kind"),
        "generated_at": m.get("generated_at"),
        "syft_version": (m.get("syft") or {}).get("version"),
        "trivy_version": (m.get("trivy") or {}).get("version"),
        "syft_ok": (m.get("syft") or {}).get("ok"),
        "trivy_ok": (m.get("trivy") or {}).get("ok"),
    }
    for prefix, (tool, fmt) in BLOCKS.items():
        block = (m.get(tool) or {}).get(fmt) or {}
        for k, v in block.items():
            if isinstance(v, (dict, list)):
                continue
            row[f"{prefix}.{k}"] = v
        if not block:
            row[f"{prefix}.__missing__"] = True

    # 耗时
    for tool in ("syft", "trivy"):
        d = (m.get(tool) or {}).get("run") or {}
        if "duration_s" in d:
            row[f"{tool}_duration_s"] = d["duration_s"]
        if d.get("exit_code") is not None:
            row[f"{tool}_exit_code"] = d["exit_code"]
    return row


def long_rows(m: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for prefix, (tool, fmt) in BLOCKS.items():
        block = (m.get(tool) or {}).get(fmt) or {}
        for k, v in block.items():
            if isinstance(v, (dict, list)):
                v = json.dumps(v, ensure_ascii=False, sort_keys=True)
            out.append(
                {
                    "artifact_id": m.get("artifact_id"),
                    "artifact_class": m.get("artifact_class"),
                    "tool": tool,
                    "format": fmt,
                    "metric": k,
                    "value": v,
                }
            )
    return out


def write_csv(path: Path, rows: list[dict[str, Any]], fields: list[str]) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow(r)


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else "collected")
    out = Path(sys.argv[2] if len(sys.argv) > 2 else "out")
    meta_csv = Path(
        sys.argv[3] if len(sys.argv) > 3 else "bench/artifacts.csv"
    )
    out.mkdir(parents=True, exist_ok=True)

    files = sorted(root.rglob("metrics.json"))
    if not files:
        print(f"::error::{root} 下没有找到任何 metrics.json", file=sys.stderr)
        return 1

    meta = load_meta(meta_csv)
    wide: list[dict[str, Any]] = []
    long: list[dict[str, Any]] = []
    nested: list[dict[str, Any]] = []

    for p in files:
        try:
            m = json.loads(p.read_text(encoding="utf-8"))
        except Exception as e:  # noqa: BLE001
            print(f"::warning::跳过无法解析的 {p}: {e}", file=sys.stderr)
            continue
        nested.append(m)
        row = flatten(m)
        info = meta.get(row["artifact_id"] or "", {})
        row["ecosystem"] = (info.get("ecosystem") or "").strip()
        row["toolchain"] = (info.get("toolchain") or "").strip()
        row["repo"] = (info.get("repo") or "").strip()
        row["commit"] = (info.get("ref") or "").strip()
        wide.append(row)
        long.extend(long_rows(m))

    if not wide:
        print("::error::没有可用记录", file=sys.stderr)
        return 1

    # ---- 列顺序：元信息 -> 生态 -> 各块指标 ----
    head = [
        "artifact_id",
        "artifact_class",
        "ecosystem",
        "toolchain",
        "repo",
        "commit",
        "target_kind",
        "syft_version",
        "trivy_version",
        "syft_ok",
        "trivy_ok",
        "syft_duration_s",
        "trivy_duration_s",
        "generated_at",
    ]
    seen = set(head)
    extra: list[str] = []
    for r in wide:
        for k in r:
            if k not in seen:
                seen.add(k)
                extra.append(k)
    fields = head + sorted(extra, key=lambda s: (s.split(".")[0], s))

    wide.sort(key=lambda r: (r.get("artifact_id") or "", r.get("artifact_class") or ""))
    write_csv(out / "manifest.csv", wide, fields)

    lfields = ["artifact_id", "artifact_class", "tool", "format", "metric", "value"]
    long.sort(
        key=lambda r: (
            r["artifact_id"] or "",
            r["artifact_class"] or "",
            r["tool"] or "",
            r["format"] or "",
            r["metric"] or "",
        )
    )
    write_csv(out / "metrics_long.csv", long, lfields)

    (out / "manifest.json").write_text(
        json.dumps(nested, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # ---- summary.md ----
    lines = [
        "# 采集摘要",
        "",
        f"共 {len(wide)} 条 (制品 × 类别) 记录，来自 {len(files)} 个 metrics.json。",
        "",
        "| 制品 | 类别 | 生态 | Syft CDX | 组件 | 哈希 | 依赖边 | Trivy CDX | 组件 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in wide:
        lines.append(
            "| {id} | {cls} | {eco} | {sv} | {cc} | {wh} | {de} | {tv} | {tcc} |".format(
                id=r.get("artifact_id"),
                cls=r.get("artifact_class"),
                eco=r.get("ecosystem") or "-",
                sv=r.get("syft.cdx.spec_version") or "-",
                cc=r.get("syft.cdx.component_count", "-"),
                wh=r.get("syft.cdx.with_hash", "-"),
                de=r.get("syft.cdx.dependency_edges", "-"),
                tv=r.get("trivy.cdx.spec_version") or "-",
                tcc=r.get("trivy.cdx.component_count", "-"),
            )
        )
    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(
        f"清单完成：{len(wide)} 行 × {len(fields)} 列 -> {out/'manifest.csv'}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
