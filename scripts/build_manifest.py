#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""汇总所有 metrics.json，产出可分析的清单。

输入：download-artifact 解出来的目录树，内含若干 metrics.json
输出：
  manifest.csv       一行一个 (制品, 类别)，列按 工具.模式.格式.指标 展平
  metrics_long.csv   一行一个 (制品, 类别, 工具, 模式, 格式, 指标, 值)，便于透视
  manifest.json      全量嵌套原始结构
  summary.md         人读摘要
  gaps.csv           同一制品下"某路径有产出、另一路径为 0"的对照行，
                     用于把"输入形态不匹配"从"能力缺失"里摘出来
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path
from typing import Any

# 展平时取哪些块：(列前缀, 在 metrics.json 中的路径)
# 顺序决定 CSV 列的出现顺序。
BLOCKS: list[tuple[str, tuple[str, ...]]] = [
    ("syft.cdx", ("syft", "cyclonedx")),
    ("syft.spdx", ("syft", "spdx")),
    ("trivy.fs", ("trivy", "modes", "fs", "cyclonedx")),
    ("trivy.rootfs", ("trivy", "modes", "rootfs", "cyclonedx")),
    ("trivy.chain", ("trivy", "chain", "cyclonedx")),
    ("trivy.vuln.fs", ("trivy", "vuln", "fs", "metrics")),
    ("trivy.vuln.rootfs", ("trivy", "vuln", "rootfs", "metrics")),
    ("syft.unpacked", ("unpacked", "syft_cdx")),
    ("trivy.unpacked", ("unpacked", "trivy_cdx")),
]


def dig(d: Any, path: tuple[str, ...], default: Any = None) -> Any:
    cur = d
    for k in path:
        if not isinstance(cur, dict) or k not in cur:
            return default
        cur = cur[k]
    return cur


def load_meta(csv_path: Path) -> dict[str, dict[str, str]]:
    if not csv_path.exists():
        return {}
    with csv_path.open(encoding="utf-8-sig") as f:
        return {(r.get("id") or "").strip(): r for r in csv.DictReader(f)}


def _manifests(m: dict[str, Any]) -> str:
    """把目标自身与解包后的清单文件合并显示。

    二进制制品的清单文件通常"藏"在归档内部，只查归档文件本身会显示"无"，
    从而误导成"该制品没有可解析清单"。解包后的发现必须一起露出。

    注意：npm 的 `npm pack` tarball 只含 package.json，**从不含锁文件**。
    因此 node 制品解包后能看到 package.json，但依赖仍然解析为 0——这两件事
    要分开看，不能因为"看到 package.json 了"就以为依赖能出来。
    """
    own = list(m.get("manifests") or [])
    un = list(dig(m, ("unpacked", "manifests")) or [])
    extra = [x for x in un if x not in own]
    parts = own + ([f"解包:{','.join(extra)}"] if extra else [])
    return ";".join(parts) if parts else "无"


def flatten(m: dict[str, Any]) -> dict[str, Any]:
    row: dict[str, Any] = {
        "artifact_id": m.get("artifact_id"),
        "artifact_class": m.get("artifact_class"),
        "target_kind": m.get("target_kind"),
        "generated_at": m.get("generated_at"),
        "syft_version": dig(m, ("syft", "version")),
        "trivy_version": dig(m, ("trivy", "version")),
        "syft_ok": dig(m, ("syft", "ok")),
        "trivy_ok": dig(m, ("trivy", "ok")),
        "empty_results": ";".join(m.get("empty_results") or []),
        "manifests": _manifests(m),
        # F8 的核心维度：依赖能否被解析，分水岭是锁文件而不是 manifest。
        # 必须单独成列，否则 P3 无法把"制品本身零依赖"与"工具解析不了"分开。
        "has_lockfile": bool(m.get("has_lockfile")),
        "lockfiles": ";".join(m.get("lockfiles") or []) or "无",
        "unpacked_has_lockfile": bool(dig(m, ("unpacked", "lockfiles"))),
    }
    for prefix, path in BLOCKS:
        block = dig(m, path) or {}
        if not block:
            row[f"{prefix}.__missing__"] = True
            continue
        for k, v in block.items():
            if isinstance(v, (dict, list)):
                continue
            row[f"{prefix}.{k}"] = v

    # 耗时
    for tool in ("syft", "trivy"):
        d = dig(m, (tool, "run")) or {}
        if "duration_s" in d:
            row[f"{tool}_duration_s"] = d["duration_s"]
        if d.get("exit_code") is not None:
            row[f"{tool}_exit_code"] = d["exit_code"]
    return row


def long_rows(m: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for prefix, path in BLOCKS:
        block = dig(m, path) or {}
        tool, *rest = prefix.split(".")
        mode = rest[0] if len(rest) > 1 else ""
        fmt = rest[-1] if len(rest) > 1 else rest[0]
        for k, v in block.items():
            if isinstance(v, (dict, list)):
                v = json.dumps(v, ensure_ascii=False, sort_keys=True)
            out.append(
                {
                    "artifact_id": m.get("artifact_id"),
                    "artifact_class": m.get("artifact_class"),
                    "tool": tool,
                    "mode": mode,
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


def gap_rows(wide: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """列出同一制品下各采集路径产出数的差异。

    目的不是判优劣，而是把"输入形态不匹配"从"能力缺失"里摘出来。例如
    trivy.fs 与 trivy.rootfs 在同一二进制上分别是 0 和 282，这个差值必须
    单独可见，否则会被误读成 Trivy 不支持二进制。
    """
    rows = []
    for r in wide:
        # 只比同类量：一律用 component_count_software。
        # 不做回退——若某路径缺这个字段就跳过它，绝不用 component_count 顶替。
        # component_count 含 type=file 的源文件和 pkg:github 的 CI action，
        # 和"依赖数"不是一回事，混进同一张表会得出"路径 A 更好"的错误结论。
        cells: dict[str, int] = {}
        for prefix, _ in BLOCKS:
            v = r.get(f"{prefix}.component_count_software")
            if v is not None:
                cells[prefix] = v
        if not cells:
            continue
        top = max(cells.values())
        if top == 0:
            continue
        zero = [k for k, v in cells.items() if v == 0]
        if not zero:
            continue
        rows.append(
            {
                "artifact_id": r.get("artifact_id"),
                "artifact_class": r.get("artifact_class"),
                "ecosystem": r.get("ecosystem") or "",
                "best_path": max(cells, key=lambda k: cells[k]),
                "best_value": top,
                "zero_paths": ";".join(sorted(zero)),
                "all_paths": ";".join(f"{k}={v}" for k, v in sorted(cells.items())),
            }
        )
    return rows


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else "collected")
    out = Path(sys.argv[2] if len(sys.argv) > 2 else "out")
    meta_csv = Path(sys.argv[3] if len(sys.argv) > 3 else "artifacts.csv")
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
        "empty_results",
        "manifests",
        "has_lockfile",
        "lockfiles",
        "unpacked_has_lockfile",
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

    lfields = ["artifact_id", "artifact_class", "tool", "mode", "format", "metric", "value"]
    long.sort(
        key=lambda r: (
            r["artifact_id"] or "",
            r["artifact_class"] or "",
            r["tool"] or "",
            r["mode"] or "",
            r["metric"] or "",
        )
    )
    write_csv(out / "metrics_long.csv", long, lfields)

    gaps = gap_rows(wide)
    write_csv(
        out / "gaps.csv",
        gaps,
        [
            "artifact_id",
            "artifact_class",
            "ecosystem",
            "best_path",
            "best_value",
            "zero_paths",
            "all_paths",
        ],
    )

    (out / "manifest.json").write_text(
        json.dumps(nested, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # ---- summary.md ----
    lines = [
        "# 采集摘要",
        "",
        f"共 {len(wide)} 条 (制品 × 类别) 记录，来自 {len(files)} 个 metrics.json。",
        "",
        "| 制品 | 类别 | 生态 | 清单文件 | Syft CDX | 软件组件 | 哈希 | 依赖边 | Trivy fs | Trivy rootfs | 串联 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]

    def n(r: dict[str, Any], k: str) -> str:
        v = r.get(k)
        return "-" if v is None else str(v)

    for r in wide:
        lines.append(
            "| {id} | {cls} | {eco} | {mf} | {sv} | {cc} | {wh} | {de} | {fs} | {rf} | {ch} |".format(
                id=r.get("artifact_id"),
                cls=r.get("artifact_class"),
                eco=r.get("ecosystem") or "-",
                mf=(r.get("manifests") or "**无**"),
                sv=r.get("syft.cdx.spec_version") or "-",
                cc=n(r, "syft.cdx.component_count_software"),
                wh=n(r, "syft.cdx.with_hash"),
                de=n(r, "syft.cdx.dependency_edges"),
                fs=n(r, "trivy.fs.component_count_software"),
                rf=n(r, "trivy.rootfs.component_count_software"),
                ch=n(r, "trivy.chain.component_count_software"),
            )
        )

    if gaps:
        lines += ["", "## 组件数差异（同一制品下各采集路径不一致）", ""]
        lines += [
            "| 制品 | 类别 | 最佳路径 | 组件 | 零产出路径 |",
            "| --- | --- | --- | --- | --- |",
        ]
        for g in gaps:
            lines.append(
                f"| {g['artifact_id']} | {g['artifact_class']} | {g['best_path']} "
                f"| {g['best_value']} | {g['zero_paths']} |"
            )

    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(
        f"清单完成：{len(wide)} 行 × {len(fields)} 列 -> {out/'manifest.csv'}；"
        f"产出差异 {len(gaps)} 条 -> {out/'gaps.csv'}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
