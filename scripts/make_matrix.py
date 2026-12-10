#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 artifacts.csv 转成 GitHub Actions 的 matrix JSON。

输出写到 $GITHUB_OUTPUT（若存在），否则打印到 stdout。
matrix 是对象数组，字段名与 workflow 中 matrix.* 对应。

可选环境变量：
  BENCH_FILTER  逗号分隔的 id 列表，只保留命中的制品（便于单点重跑）
"""
from __future__ import annotations

import csv
import json
import os
import re
import sys
from pathlib import Path

SHA_RE = re.compile(r"[0-9a-f]{40}")

FIELDS = (
    "id",
    "ecosystem",
    "toolchain",
    "version",
    "repo",
    "ref",
    "build_cmd",
    "artifact_glob",
)

# 生态 -> 允许的构建工具链
TOOLCHAINS = {
    "java": {"maven", "gradle"},
    "node": {"npm"},
    "python": {"pip"},
    "go": {"go"},
    "rust": {"cargo"},
    "dotnet": {"dotnet"},
}


def main() -> int:
    path = Path(sys.argv[1] if len(sys.argv) > 1 else "bench/artifacts.csv")
    if not path.exists():
        print(f"::error::找不到 {path}")
        return 1

    with path.open(encoding="utf-8-sig") as f:
        rows = [r for r in csv.DictReader(f) if (r.get("id") or "").strip()]

    filt = {
        s.strip()
        for s in (os.environ.get("BENCH_FILTER") or "").split(",")
        if s.strip()
    }

    errs: list[str] = []
    seen: set[str] = set()
    out: list[dict] = []

    for i, r in enumerate(rows, 2):
        rid = (r.get("id") or "").strip()
        eco = (r.get("ecosystem") or "").strip().lower()
        tc = (r.get("toolchain") or "").strip().lower()
        ver = (r.get("version") or "").strip()
        repo = (r.get("repo") or "").strip()
        ref = (r.get("ref") or "").strip()
        glob = (r.get("artifact_glob") or "").strip()

        if filt and rid not in filt:
            continue

        if rid in seen:
            errs.append(f"第 {i} 行：id 重复 {rid}")
        seen.add(rid)

        if eco not in TOOLCHAINS:
            errs.append(f"第 {i} 行：ecosystem 非法 {eco!r}（允许 {sorted(TOOLCHAINS)}）")
        elif tc not in TOOLCHAINS[eco]:
            errs.append(
                f"第 {i} 行：toolchain {tc!r} 与 ecosystem {eco!r} 不匹配"
                f"（允许 {sorted(TOOLCHAINS[eco])}）"
            )

        if repo.count("/") != 1:
            errs.append(f"第 {i} 行：repo 应为 owner/name，实际 {repo!r}")

        # ref 必须是 40 位 commit SHA。用分支名会让"同一份 CSV"在不同时间产出
        # 不同制品，破坏可复现性——这是实证研究里最常见的隐性失效点。
        if not SHA_RE.fullmatch(ref):
            errs.append(
                f"第 {i} 行：ref 必须是 40 位 commit SHA（当前 {ref!r}），"
                "不允许用分支名或 tag"
            )

        if not (r.get("build_cmd") or "").strip():
            errs.append(f"第 {i} 行：build_cmd 为空")
        if not glob:
            errs.append(f"第 {i} 行：artifact_glob 为空")
        if not ver:
            errs.append(f"第 {i} 行：version 为空（工具链版本必须显式锁定）")

        out.append({k: (r.get(k) or "").strip() for k in FIELDS})

    if filt and not out:
        errs.append(f"BENCH_FILTER={sorted(filt)} 未命中任何制品")

    if errs:
        for e in errs:
            print(f"::error::{e}")
        return 1

    payload = json.dumps(out, ensure_ascii=False, separators=(",", ":"))
    lines = f"matrix={payload}\ncount={len(out)}\n"

    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as f:
            f.write(lines)
    else:
        sys.stdout.write(lines)

    ecos = sorted({r["ecosystem"] for r in out})
    print(
        f"生成 {len(out)} 个制品任务，覆盖 {len(ecos)} 个生态：{','.join(ecos)}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
