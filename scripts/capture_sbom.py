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

3. **Trivy 的输入形态决定成败，不能替工具猜**。实测同一份 Go 二进制：
       trivy fs      <目录>  -> 0 组件
       trivy rootfs  <目录>  -> 282 组件 / 9 漏洞
       trivy fs      <文件>  -> 0 组件
   二进制分析只在 rootfs / image 目标下启用。所以默认两种模式都跑、分别落盘，
   由数据决定哪种模式对该制品有效，而不是在采集阶段就写死。

4. **串联路径单独记**。`trivy sbom <syft 的 CDX>` 能在不接触原制品的情况下补出
   漏洞（实测 283 组件 / 9 漏洞 / 0.8s）。这是"多工具并集"最核心的机制，必须
   单独测量，否则会把串联能力误算进单工具能力。

5. **失败也要留痕**。工具崩了、超时了、输出非法 JSON、返回 0 组件，都要写进
   metrics.json，否则后续分析会把"没采到"误当成"不支持"。

用法
----
  python capture_sbom.py --id node-express --class source-tree --target src --out sbom/x/source-tree
  python capture_sbom.py --id node-express --class binary --target dist/a.tgz \
         --trivy-target dist --trivy-mode fs,rootfs --chain --out sbom/x/binary
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

STDERR_TAIL = 1500  # 字符
VER_RE = re.compile(r"v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?)")

# 各生态的"清单文件"。记录它们的存在与否，是为了让"工具扫不出东西"能被区分成
# 两种完全不同的原因：工具不支持该生态，还是目标本身没有可解析的清单。
# 实测 npm 生态必须依赖锁文件——express 的 package.json 有 28 条依赖，Syft 一条
# 都没识别；换成有 package-lock.json 的仓库才有产出。
MANIFEST_FILES = (
    # node
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "package.json",
    # python
    "requirements.txt",
    "poetry.lock",
    "Pipfile.lock",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    # java
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "gradle.lockfile",
    # go
    "go.mod",
    "go.sum",
    # rust
    "Cargo.lock",
    "Cargo.toml",
    # dotnet
    "packages.lock.json",
    "Directory.Packages.props",
)

# 锁文件单独列出。F8 的受控实验表明：依赖能不能被解析出来，分水岭是**有没有
# 锁文件**，而不是有没有 manifest。npm 侧 0→65、pypi 侧 0→79，两个工具一致。
# 因此 `has_lockfile` 必须成为采集时的一等字段，否则 P3 分析时只能靠人眼
# 翻目录，且无法在统计上把"制品本身没依赖"与"工具解析不了"分开。
LOCKFILES = (
    # node
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    # python
    "poetry.lock",
    "Pipfile.lock",
    "uv.lock",
    "pdm.lock",
    # java
    "gradle.lockfile",
    # go
    "go.sum",
    # rust
    "Cargo.lock",
    # dotnet
    "packages.lock.json",
)


def detect_lockfiles(root: Path) -> list[str]:
    """列出目标目录里存在的锁文件（查两层，与 detect_manifests 同口径）。

    注意 `go.sum` 与 `Cargo.lock` 都算锁文件：它们钉住了具体版本与哈希，
    是 Go / Rust 依赖可解析的实际依据。`Directory.Packages.props` 只是
    集中版本声明，不含解析结果，故不计入。
    """
    base = root if root.is_dir() else root.parent
    dirs = [base]
    try:
        dirs += [d for d in base.iterdir() if d.is_dir() and not d.name.startswith(".")][:6]
    except OSError:
        pass

    found: list[str] = []
    for d in dirs:
        try:
            names = {p.name for p in d.iterdir() if p.is_file()}
        except OSError:
            continue
        for f in LOCKFILES:
            if f in names and f not in found:
                found.append(f)
    return found


def detect_manifests(root: Path) -> list[str]:
    """列出目标目录里存在的清单文件。

    查两层：npm 的 tarball 解包后内容在 `package/` 子目录下，只查一层会漏掉
    子目录里的清单文件，进而把"包里有清单"误判成"没有"。

    实测提醒：`npm pack` 产出的 tarball **只含 package.json，不含锁文件**。
    所以 node 制品这里会显示 `package.json`，但依赖仍然解析为 0——看到清单
    文件不等于依赖能出来，这两件事必须分开判断（见报告 F8）。
    """
    base = root if root.is_dir() else root.parent
    dirs = [base]
    try:
        dirs += [d for d in base.iterdir() if d.is_dir() and not d.name.startswith(".")][:6]
    except OSError:
        pass

    found: list[str] = []
    for d in dirs:
        try:
            names = {p.name for p in d.iterdir() if p.is_file()}
        except OSError:
            continue
        for m in MANIFEST_FILES:
            if m in names and m not in found:
                found.append(m)
        if any(n.endswith(".csproj") for n in names) and "*.csproj" not in found:
            found.append("*.csproj")
    return found


# Syft 对不同归档格式的支持面并不一致：实测能自动解包 .tgz，但不能解包 .whl。
# 不显式解包就会把"工具没拆包"记成"制品无供给"。
ARCHIVE_EXT = (".whl", ".zip", ".jar", ".nupkg", ".tgz", ".tar.gz", ".tar")


def maybe_unpack(p: Path, dest: Path) -> Path | None:
    """把归档解到 dest。不是归档或解包失败返回 None。"""
    name = p.name.lower()
    if not p.is_file() or not any(name.endswith(e) for e in ARCHIVE_EXT):
        return None
    dest.mkdir(parents=True, exist_ok=True)
    try:
        if name.endswith((".zip", ".whl", ".jar", ".nupkg")):
            import zipfile

            with zipfile.ZipFile(p) as z:
                z.extractall(dest)
        else:
            import tarfile

            with tarfile.open(p) as t:
                try:
                    t.extractall(dest, filter="data")  # py>=3.12
                except TypeError:
                    t.extractall(dest)
        return dest
    except Exception as e:  # noqa: BLE001
        print(f"::warning::解包失败 {p}: {e}", file=sys.stderr)
        return None


# --------------------------------------------------------------------------
# 通用
# --------------------------------------------------------------------------
def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def dig(d: Any, path: tuple[str, ...], default: Any = None) -> Any:
    cur = d
    for k in path:
        if not isinstance(cur, dict) or k not in cur:
            return default
        cur = cur[k]
    return cur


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
    tool_list = (tools.get("components") or []) if isinstance(tools, dict) else tools

    vulns = doc.get("vulnerabilities") or []
    sev: dict[str, int] = {}
    for v in vulns:
        s = None
        for r in v.get("ratings") or []:
            if r.get("severity"):
                s = str(r["severity"]).upper()
                break
        if not s:
            raw = v.get("severity")
            s = str(raw).upper() if isinstance(raw, str) and raw else "UNKNOWN"
        sev[s] = sev.get(s, 0) + 1

    def has(c: dict, k: str) -> bool:
        v = c.get(k)
        if isinstance(v, (list, dict)):
            return len(v) > 0
        return v not in (None, "")

    # 组件类型必须拆开看。实测解包一个 wheel 后 Syft 报 27 个组件，其中 26 个是
    # type=file 的单个源文件，真正的依赖只有 1 个（包自身）。若不拆类型，
    # component_count 会随文件数膨胀，和依赖数量完全不是一回事。
    def scheme(c: dict) -> str:
        """取 purl 的 type 段：pkg:npm/lodash@4.17.21 -> npm。"""
        purl = c.get("purl") or ""
        if not purl.startswith("pkg:"):
            return ""
        return purl[4:].split("/")[0].split("@")[0]

    types: dict[str, int] = {}
    schemes: dict[str, int] = {}
    for c in comps:
        t = c.get("type") or "unknown"
        types[t] = types.get(t, 0) + 1
        s = scheme(c)
        if s:
            schemes[s] = schemes.get(s, 0) + 1
    non_file = sum(1 for c in comps if (c.get("type") or "") != "file")

    # 噪声有两类，判定依据完全不同，必须分别拦：
    #  1) type=file：Syft 把制品里的单个源文件当组件报，数量随文件数膨胀；
    #  2) purl scheme=github：Syft 会扫描 .github/workflows/*.yml，把工作流里
    #     引用的 action（actions/checkout 等）当成组件报。这些在 CycloneDX 里
    #     type 写的是 library、purl 是 pkg:github/...，**光按 type 过滤拦不住**。
    #     lodash 的 npm tarball 因此虚报 20 个「软件组件」，实际 npm 依赖为 0。
    #     这一条是 P2.3 冒烟阶段实测踩出来的，见报告 F6。
    #
    # 但只按 type 过滤还不够：`trivy sbom <syft.cdx>` 这一步会把 Syft 的
    # type=file 重写成 type=application，噪声会重新混进来（lodash 串联后
    # 凭空多出 8 个「软件组件」）。所以再加一条硬判据——**必须带 purl**。
    # 六生态的真实包（npm/pypi/maven/golang/cargo/nuget）都带 purl，
    # 而没有 purl 的组件在本研究里一律不算依赖。
    NOISE_TYPES = {"file", "github-action"}
    NOISE_SCHEMES = {"github"}

    def is_software(c: dict) -> bool:
        if (c.get("type") or "") in NOISE_TYPES:
            return False
        if not (c.get("purl") or ""):
            return False
        return scheme(c) not in NOISE_SCHEMES

    software = sum(1 for c in comps if is_software(c))
    with_purl = sum(1 for c in comps if c.get("purl"))

    return {
        "spec_version": doc.get("specVersion"),
        "bom_format": doc.get("bomFormat"),
        "component_count": len(comps),
        "component_count_no_file": non_file,
        "component_count_software": software,
        "component_count_with_purl": with_purl,
        "component_types": dict(sorted(types.items())),
        "purl_schemes": dict(sorted(schemes.items())),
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
        "with_copyright": sum(1 for c in comps if has(c, "copyright")),
        "dependency_nodes": len(deps),
        "dependency_edges": sum(len(d.get("dependsOn") or []) for d in deps),
        "has_metadata_component": bool(meta.get("component")),
        "has_metadata_supplier": bool(meta.get("supplier")),
        "has_metadata_manufacturer": bool(meta.get("manufacturer")),
        "has_metadata_authors": bool(meta.get("authors")),
        "has_metadata_timestamp": bool(meta.get("timestamp")),
        "tool_count": len(tool_list),
        "has_serial_number": bool(doc.get("serialNumber")),
        "has_signature": "signature" in doc,
        "has_compositions": bool(doc.get("compositions")),
        "has_vulnerabilities": bool(vulns),
        "vulnerability_count": len(vulns),
        "vuln_by_severity": dict(sorted(sev.items())),
        "vuln_with_score": sum(
            1 for v in vulns if any(r.get("score") is not None for r in (v.get("ratings") or []))
        ),
        "vuln_with_recommendation": sum(1 for v in vulns if v.get("recommendation")),
        "vuln_with_description": sum(1 for v in vulns if v.get("description")),
        "vuln_with_affects": sum(1 for v in vulns if v.get("affects")),
        "vuln_with_advisories": sum(1 for v in vulns if v.get("advisories")),
        "vuln_with_source": sum(1 for v in vulns if v.get("source")),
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
        "has_external_document_refs": bool(doc.get("externalDocumentRefs")),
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
        "is_empty": len(vulns) == 0,
        "unique_vuln_ids": len({v.get("VulnerabilityID") for v in vulns}),
        "by_severity": dict(sorted(sev.items())),
        "with_cvss": sum(1 for v in vulns if v.get("CVSS")),
        "with_fixed_version": sum(1 for v in vulns if v.get("FixedVersion")),
        "with_references": sum(1 for v in vulns if v.get("References")),
        "with_description": sum(1 for v in vulns if v.get("Description")),
        "with_cwe": sum(1 for v in vulns if v.get("CweIDs")),
        "with_published_date": sum(1 for v in vulns if v.get("PublishedDate")),
        "with_title": sum(1 for v in vulns if v.get("Title")),
        "with_pkg_name": sum(1 for v in vulns if v.get("PkgName")),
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
    ap.add_argument("--target", required=True, help="Syft 要扫描的路径（可为单文件）")
    ap.add_argument(
        "--trivy-target",
        default=None,
        help="Trivy 要扫描的路径，默认与 --target 相同。"
        "rootfs 模式必须是目录（二进制分析只在 rootfs 下启用）",
    )
    ap.add_argument(
        "--trivy-mode",
        default="fs",
        help="逗号分隔的 Trivy 子命令，可选 fs / rootfs，默认 fs。"
        "binary 类建议 fs,rootfs 两种都跑",
    )
    ap.add_argument(
        "--chain",
        action="store_true",
        help="额外执行 `trivy sbom <syft 的 CDX>`，测量串联补漏洞的能力",
    )
    ap.add_argument(
        "--unpack",
        action="store_true",
        help="目标是归档（whl/tgz/jar/zip）时，额外解包再扫一次。"
        "Syft 不会自动解包 .whl，不解包会把 0 组件误记成无供给",
    )
    ap.add_argument("--out", required=True, help="输出目录")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument(
        "--skip-trivy-vuln",
        action="store_true",
        help="跳过 Trivy 原生漏洞扫描（无网络或不需要时）",
    )
    args = ap.parse_args()

    target = Path(args.target).resolve()
    trivy_target = Path(args.trivy_target).resolve() if args.trivy_target else target
    modes = [m.strip() for m in args.trivy_mode.split(",") if m.strip()]
    bad = [m for m in modes if m not in ("fs", "rootfs")]
    if bad:
        print(f"::error::--trivy-mode 只接受 fs / rootfs，收到 {bad}", file=sys.stderr)
        return 2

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
        "trivy_target": str(trivy_target),
        "trivy_modes": modes,
        "manifests": detect_manifests(target),
        "trivy_manifests": detect_manifests(trivy_target),
        "lockfiles": detect_lockfiles(target),
        "has_lockfile": bool(detect_lockfiles(target)),
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "syft": {"version": tool_version("syft"), "ok": False},
        "trivy": {
            "version": tool_version("trivy", ["--version"]),
            "modes": {},
            "ok": False,
        },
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

    # ---- Trivy：按模式逐个跑 SBOM ----
    for mode in modes:
        mt = trivy_target
        if mode == "rootfs" and not mt.is_dir():
            mt = mt.parent
            print(
                f"::warning::rootfs 需要目录，目标为文件，改用其父目录 {mt}",
                file=sys.stderr,
            )
        outp = out / f"trivy.{mode}.cdx.json"
        r = run(
            [
                "trivy",
                mode,
                "--quiet",
                "--scanners",
                "vuln,license",
                "--format",
                "cyclonedx",
                "--output",
                str(outp),
                str(mt),
            ],
            timeout=args.timeout,
        )
        block: dict[str, Any] = {"run": r, "scan_path": str(mt)}
        doc, err = load_json(outp)
        if doc is not None:
            block["cyclonedx"] = cdx_metrics(doc)
            block["empty"] = block["cyclonedx"]["is_empty"]
        else:
            block["cyclonedx_error"] = err
        metrics["trivy"]["modes"][mode] = block
        if r["ok"]:
            metrics["trivy"]["ok"] = True

    # ---- Trivy：原生漏洞报告（按模式分别跑）----
    # 不能按"目标是目录就 rootfs"这种启发式来选：源码树是目录，但 rootfs 在它
    # 上面只能找到 OS 包，实测漏洞数从 13 掉到 0。模式必须与 CDX 采集保持一致。
    if not args.skip_trivy_vuln:
        metrics["trivy"]["vuln"] = {}
        for mode in modes:
            mt = trivy_target
            if mode == "rootfs" and not mt.is_dir():
                mt = mt.parent
            tv_p = out / f"trivy.{mode}.vuln.json"
            r = run(
                [
                    "trivy",
                    mode,
                    "--quiet",
                    "--scanners",
                    "vuln",
                    "--format",
                    "json",
                    "--output",
                    str(tv_p),
                    str(mt),
                ],
                timeout=args.timeout,
            )
            vblock: dict[str, Any] = {"run": r, "scan_path": str(mt)}
            doc, err = load_json(tv_p)
            if doc is not None:
                vblock["metrics"] = trivy_vuln_metrics(doc)
            else:
                vblock["metrics_error"] = err
            metrics["trivy"]["vuln"][mode] = vblock

    # ---- 串联：Trivy 消费 Syft 的 CDX ----
    if args.chain and cdx_p.exists():
        ch_p = out / "trivy.chain.cdx.json"
        r = run(
            [
                "trivy",
                "sbom",
                "--quiet",
                "--scanners",
                "vuln",
                "--format",
                "cyclonedx",
                "--output",
                str(ch_p),
                str(cdx_p),
            ],
            timeout=args.timeout,
        )
        chain: dict[str, Any] = {"run": r}
        doc, err = load_json(ch_p)
        if doc is not None:
            chain["cyclonedx"] = cdx_metrics(doc)
            chain["empty"] = chain["cyclonedx"]["is_empty"]
        else:
            chain["cyclonedx_error"] = err
        metrics["trivy"]["chain"] = chain

    # ---- 解包后再扫（针对工具不自动拆包的归档）----
    if args.unpack:
        metrics["unpacked"] = {"applied": False}
        d = maybe_unpack(target, out / "unpacked")
        if d is not None:
            metrics["unpacked"]["applied"] = True
            metrics["unpacked"]["path"] = str(d)
            metrics["unpacked"]["manifests"] = detect_manifests(d)
            metrics["unpacked"]["lockfiles"] = detect_lockfiles(d)

            us_p = out / "syft.unpacked.cdx.json"
            r = run(["syft", f"dir:{d}", "-q", "-o", f"cyclonedx-json={us_p}"], timeout=args.timeout)
            metrics["unpacked"]["syft_run"] = r
            doc, err = load_json(us_p)
            if doc is not None:
                metrics["unpacked"]["syft_cdx"] = cdx_metrics(doc)
            else:
                metrics["unpacked"]["syft_error"] = err

            ut_p = out / "trivy.unpacked.cdx.json"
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
                    str(ut_p),
                    str(d),
                ],
                timeout=args.timeout,
            )
            metrics["unpacked"]["trivy_run"] = r
            doc, err = load_json(ut_p)
            if doc is not None:
                metrics["unpacked"]["trivy_cdx"] = cdx_metrics(doc)
            else:
                metrics["unpacked"]["trivy_error"] = err

    # ---- 控制台摘要 ----
    sc = metrics["syft"].get("cyclonedx") or {}
    parts = [
        f"syft={metrics['syft']['version']} cdx={sc.get('spec_version')} "
        f"comp={sc.get('component_count_software')}/{sc.get('component_count')} "
        f"edges={sc.get('dependency_edges')}"
    ]
    for mode in modes:
        b = metrics["trivy"]["modes"].get(mode) or {}
        c = b.get("cyclonedx") or {}
        parts.append(
            f"trivy[{mode}]={c.get('spec_version')} comp={c.get('component_count_software')}/{c.get('component_count')} "
            f"vuln={c.get('vulnerability_count')}"
        )
    ch = dig(metrics, ("trivy", "chain", "cyclonedx")) or {}
    if ch:
        parts.append(
            f"chain comp={ch.get('component_count_software')}/{ch.get('component_count')} "
            f"vuln={ch.get('vulnerability_count')}"
        )
    print(f"[{args.id}/{args.artifact_class}] " + " | ".join(parts))

    # 空结果必须显式告警。实测 Trivy 用 fs 扫二进制时 exit_code=0、JSON 合法、
    # components=[] —— 只看退出码会把它记成"支持"，这是测量污染。
    empties: list[str] = []
    if sc.get("is_empty"):
        empties.append("syft")
    for mode in modes:
        b = metrics["trivy"]["modes"].get(mode) or {}
        if (b.get("cyclonedx") or {}).get("is_empty"):
            empties.append(f"trivy[{mode}]")
    for name in empties:
        print(
            f"::warning::{args.id}/{args.artifact_class}: {name} 返回 0 个组件，"
            "需在编码阶段判为『该工具对该制品类别无产出』而非『不支持字段』"
        )
    if empties:
        metrics["empty_results"] = empties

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

    (out / "metrics.json").write_text(
        json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # 只要两个工具都完全失败，就以非零退出码标记该任务，便于 workflow 汇总
    if not metrics["syft"]["ok"] and not metrics["trivy"]["ok"]:
        print("::error::Syft 与 Trivy 均未产出结果", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
