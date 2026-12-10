#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""对单个目标运行 Syft / Trivy，采集 SBOM 与漏洞报告，并抽取可比指标。

设计要点
--------
1. **不判断对错，只记录事实**。脚本只跑工具、存原始输出、数格子，不做任何
   "这个字段有没有" 的语义裁决 —— 语义裁决留给 P3 的编码环节，避免测量与
   判定耦合。
2. **artifact_class 是一等维度**。冒烟测试已证伪"供给能力是工具常量"的假设：
   同一款 Syft 扫源码树得到 300 条依赖边，扫已编译二进制只有 1 条。因此
   每个制品必须分别在 source-tree 与 binary 两个类别下各采一次。
3. **失败也要留痕**。工具崩了、超时了、输出非法 JSON，都要写进 metrics.json
   并把 exit_code / stderr 尾部带出来，否则后续分析会把"没采到"误当成
   "不支持"。

用法
----
  python capture_sbom.py --id node-express --class source-tree --target src --out sbom/x/source-tree
  python capture_sbom.py --id node-express --class binary     --target dist --out sbom/x/binary
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

STDERR_TAIL = 1500  # 字符


# --------------------------------------------------------------------------
# 通用
# --------------------------------------------------------------------------
def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], timeout: int = 900) -> dict[str, Any]:
    """执行命令，返回 {ok, exit_code, duration_s, stderr_tail, stdout_tail}。"""
    t0 = time.monotonic()
    try:
        cp = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace",
        )
        dur = round(time.monotonic() - t0, 3)
        return {
            "cmd": cmd,
            "ok": cp.returncode == 0,
            "exit_code": cp.returncode,
            "duration_s": dur,
            "stderr_tail": (cp.stderr or "")[-STDERR_TAIL:],
            "stdout_tail": (cp.stdout or "")[-STDERR_TAIL:],
        }
    except subprocess.TimeoutExpired:
        return {
            "cmd": cmd,
            "ok": False,
            "exit_code": None,
            "duration_s": round(time.monotonic() - t0, 3),
            "stderr_tail": f"TIMEOUT after {timeout}s",
            "stdout_tail": "",
        }
    except FileNotFoundError as e:
        return {
            "cmd": cmd,
            "ok": False,
            "exit_code": 127,
            "duration_s": 0.0,
            "stderr_tail": f"NOT FOUND: {e}",
            "stdout_tail": "",
        }


VER_RE = re.compile(r"v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?)")


def tool_version(binary: str, args: list[str] | None = None) -> str | None:
    """取工具版本号。Syft 输出 `Version: 1.57.2`，Trivy 输出 `Version: 0.77.0`，
    统一抽成裸版本串，避免不同格式污染后续比对。"""
    if not shutil.which(binary):
        return None
    r = run([binary] + (args or ["version"]), timeout=60)
    if not r["ok"]:
        return None
    txt = (r["stdout_tail"] or "") + "\n" + (r["stderr_tail"] or "")
    m = VER_RE.search(txt)
    if m:
        return m.group(1)
    first = txt.strip().splitlines()
    return first[0].strip() if first else None


def load_json(p: Path) -> tuple[Any, str | None]:
    if not p.exists() or p.stat().st_size == 0:
        return None, "文件不存在或为空"
    try:
        return json.loads(p.read_text(encoding="utf-8", errors="replace")), None
    except Exception as e:  # noqa: BLE001
        return None, f"JSON 解析失败: {e}"


# --------------------------------------------------------------------------
# 指标抽取
# --------------------------------------------------------------------------
def cdx_metrics(doc: dict) -> dict[str, Any]:
    comps = doc.get("components") or []
    deps = doc.get("dependencies") or []
    meta = doc.get("metadata") or {}
    tools = meta.get("tools") or []
    # CDX 1.5+ 的 tools 可能是对象 {components:[...]}
    if isinstance(tools, dict):
        tool_list = tools.get("components") or []
    else:
        tool_list = tools

    def has(c: dict, k: str) -> bool:
        v = c.get(k)
        if isinstance(v, (list, dict)):
            return len(v) > 0
        return v not in (None, "")

    return {
        "spec_version": doc.get("specVersion"),
        "bom_format": doc.get("bomFormat"),
        "component_count": len(comps),
        "is_empty": len(comps) == 0,
        "with_hash": sum(1 for c in comps if has(c, "hashes")),
        "with_license": sum(1 for c in comps if has(c, "licenses")),
        "with_purl": sum(1 for c in comps if has(c, "purl")),
        "with_cpe": sum(1 for c in comps if has(c, "cpe")),
        "with_supplier": sum(1 for c in comps if has(c, "supplier")),
        "with_publisher": sum(1 for c in comps if has(c, "publisher")),
        "with_author": sum(1 for c in comps if has(c, "author")),
        "with_group": sum(1 for c in comps if has(c, "group")),
        "with_version": sum(1 for c in comps if has(c, "version")),
        "with_external_refs": sum(1 for c in comps if has(c, "externalReferences")),
        "with_swid": sum(1 for c in comps if has(c, "swid")),
        "with_properties": sum(1 for c in comps if has(c, "properties")),
        "with_evidence": sum(1 for c in comps if has(c, "evidence")),
        "dependency_nodes": len(deps),
        "dependency_edges": sum(len(d.get("dependsOn") or []) for d in deps),
        "has_metadata_component": bool(meta.get("component")),
        "has_metadata_supplier": bool(meta.get("supplier")),
        "has_metadata_timestamp": bool(meta.get("timestamp")),
        "tool_count": len(tool_list),
        "has_serial_number": bool(doc.get("serialNumber")),
        "has_signature": "signature" in doc,
        "has_compositions": bool(doc.get("compositions")),
        "has_vulnerabilities": bool(doc.get("vulnerabilities")),
        "vulnerability_count": len(doc.get("vulnerabilities") or []),
    }


def spdx_metrics(doc: dict) -> dict[str, Any]:
    pkgs = doc.get("packages") or []
    rels = doc.get("relationships") or []
    NA = (None, "", "NOASSERTION", "NONE")

    def has(p: dict, k: str) -> bool:
        v = p.get(k)
        if isinstance(v, (list, dict)):
            return len(v) > 0
        return v not in NA

    return {
        "spdx_version": doc.get("spdxVersion"),
        "data_license": doc.get("dataLicense"),
        "package_count": len(pkgs),
        "is_empty": len(pkgs) == 0,
        "with_checksum": sum(1 for p in pkgs if has(p, "checksums")),
        "with_license_declared": sum(1 for p in pkgs if has(p, "licenseDeclared")),
        "with_license_concluded": sum(1 for p in pkgs if has(p, "licenseConcluded")),
        "with_copyright": sum(1 for p in pkgs if has(p, "copyrightText")),
        "with_supplier": sum(1 for p in pkgs if has(p, "supplier")),
        "with_originator": sum(1 for p in pkgs if has(p, "originator")),
        "with_download_location": sum(1 for p in pkgs if has(p, "downloadLocation")),
        "with_external_refs": sum(1 for p in pkgs if has(p, "externalRefs")),
        "with_homepage": sum(1 for p in pkgs if has(p, "homepage")),
        "with_version": sum(1 for p in pkgs if has(p, "versionInfo")),
        "relationship_count": len(rels),
        "has_document_namespace": bool(doc.get("documentNamespace")),
        "has_creation_info": bool(doc.get("creationInfo")),
        "has_annotations": bool(doc.get("annotations")),
        "has_files": bool(doc.get("files")),
        "file_count": len(doc.get("files") or []),
    }


def trivy_vuln_metrics(doc: dict) -> dict[str, Any]:
    results = doc.get("Results") or []
    vulns = [v for r in results for v in (r.get("Vulnerabilities") or [])]
    sev: dict[str, int] = {}
    for v in vulns:
        s = (v.get("Severity") or "UNKNOWN").upper()
        sev[s] = sev.get(s, 0) + 1
    return {
        "result_count": len(results),
        "vuln_count": len(vulns),
        "unique_vuln_ids": len({v.get("VulnerabilityID") for v in vulns}),
        "by_severity": dict(sorted(sev.items())),
        "with_cvss": sum(1 for v in vulns if v.get("CVSS")),
        "with_fixed_version": sum(1 for v in vulns if v.get("FixedVersion")),
        "with_references": sum(1 for v in vulns if v.get("References")),
        "with_description": sum(1 for v in vulns if v.get("Description")),
        "with_cwe": sum(1 for v in vulns if v.get("CweIDs")),
        "with_published_date": sum(1 for v in vulns if v.get("PublishedDate")),
    }


# --------------------------------------------------------------------------
# 主流程
# --------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--id", required=True, help="制品 id，与 artifacts.csv 一致")
    ap.add_argument(
        "--class",
        dest="artifact_class",
        required=True,
        choices=["source-tree", "binary", "image"],
        help="制品类别，决定该次采集归入哪一维度",
    )
    ap.add_argument("--target", required=True, help="要扫描的路径")
    ap.add_argument("--out", required=True, help="输出目录")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument(
        "--skip-trivy-vuln",
        action="store_true",
        help="跳过 Trivy 漏洞扫描（无网络或不需要时）",
    )
    args = ap.parse_args()

    target = Path(args.target).resolve()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    if not target.exists():
        print(f"::error::目标不存在: {target}", file=sys.stderr)
        return 2

    target_kind = "dir" if target.is_dir() else "file"
    syft_target = f"{target_kind}:{target}"

    metrics: dict[str, Any] = {
        "artifact_id": args.id,
        "artifact_class": args.artifact_class,
        "target": str(target),
        "target_kind": target_kind,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "syft": {"version": tool_version("syft"), "ok": False},
        "trivy": {"version": tool_version("trivy", ["--version"]), "ok": False},
        "files": [],
    }

    # ---- Syft：一次输出两种格式 ----
    cdx_p, spdx_p = out / "syft.cdx.json", out / "syft.spdx.json"
    r = run(
        [
            "syft",
            syft_target,
            "-q",
            "-o",
            f"cyclonedx-json={cdx_p}",
            "-o",
            f"spdx-json={spdx_p}",
        ],
        timeout=args.timeout,
    )
    metrics["syft"]["run"] = r
    metrics["syft"]["ok"] = r["ok"]

    doc, err = load_json(cdx_p)
    if doc is not None:
        metrics["syft"]["cyclonedx"] = cdx_metrics(doc)
        metrics["syft"]["empty"] = metrics["syft"]["cyclonedx"]["is_empty"]
    else:
        metrics["syft"]["cyclonedx_error"] = err

    doc, err = load_json(spdx_p)
    if doc is not None:
        metrics["syft"]["spdx"] = spdx_metrics(doc)
    else:
        metrics["syft"]["spdx_error"] = err

    # ---- Trivy：SBOM（CDX）----
    tcdx_p = out / "trivy.cdx.json"
    r = run(
        [
            "trivy",
            "fs",
            "--quiet",
            "--scanners",
            "vuln,license",
            "--format",
            "cyclonedx",
            "--output",
            str(tcdx_p),
            str(target),
        ],
        timeout=args.timeout,
    )
    metrics["trivy"]["run"] = r
    metrics["trivy"]["ok"] = r["ok"]

    doc, err = load_json(tcdx_p)
    if doc is not None:
        metrics["trivy"]["cyclonedx"] = cdx_metrics(doc)
        metrics["trivy"]["empty"] = metrics["trivy"]["cyclonedx"]["is_empty"]
    else:
        metrics["trivy"]["cyclonedx_error"] = err

    # ---- Trivy：漏洞报告 ----
    if not args.skip_trivy_vuln:
        tv_p = out / "trivy.vuln.json"
        r = run(
            [
                "trivy",
                "fs",
                "--quiet",
                "--scanners",
                "vuln",
                "--format",
                "json",
                "--output",
                str(tv_p),
                str(target),
            ],
            timeout=args.timeout,
        )
        metrics["trivy"]["vuln_run"] = r
        doc, err = load_json(tv_p)
        if doc is not None:
            metrics["trivy"]["vuln"] = trivy_vuln_metrics(doc)
        else:
            metrics["trivy"]["vuln_error"] = err

    # ---- 产物指纹 ----
    for p in sorted(out.glob("*")):
        if p.is_file():
            metrics["files"].append(
                {
                    "name": p.name,
                    "bytes": p.stat().st_size,
                    "sha256": sha256_file(p),
                }
            )

    # ---- 控制台摘要 ----
    sc = metrics["syft"].get("cyclonedx") or {}
    tc = metrics["trivy"].get("cyclonedx") or {}
    print(
        f"[{args.id}/{args.artifact_class}] "
        f"syft={metrics['syft']['version']} cdx={sc.get('spec_version')} "
        f"comp={sc.get('component_count')} edges={sc.get('dependency_edges')} | "
        f"trivy={metrics['trivy']['version']} cdx={tc.get('spec_version')} "
        f"comp={tc.get('component_count')}"
    )

    # 空结果必须显式告警。实测 Trivy 扫独立二进制时 exit_code=0、JSON 合法、
    # components=[] —— 只看退出码会把它记成"支持"，这是测量污染。
    for tool, block in (("syft", sc), ("trivy", tc)):
        if block and block.get("is_empty"):
            print(
                f"::warning::{args.id}/{args.artifact_class}: {tool} 返回 0 个组件"
                f"（exit_code={metrics[tool]['run'].get('exit_code')}），"
                "需在编码阶段判为『该工具对该制品类别无产出』而非『不支持字段』"
            )
            metrics.setdefault("empty_results", []).append(tool)

    (out / "metrics.json").write_text(
        json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # 只要有一个工具完全失败，就以非零退出码标记该任务，便于 workflow 汇总
    if not metrics["syft"]["ok"] and not metrics["trivy"]["ok"]:
        print("::error::Syft 与 Trivy 均未产出结果", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
