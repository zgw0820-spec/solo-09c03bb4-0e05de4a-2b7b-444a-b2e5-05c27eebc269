#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""采集插件 CI · 批编译 jobserver 演练台（Flask）。

页面选择 -j2 / -j4、可勾选注入编译失败；服务端为每次演练启动一个全新的
顶层 ``make -C <本次工作区>/sample -jN all``（清掉可能从父环境泄漏的
MAKEFLAGS，确保 make 自建管道 jobserver），并用 /proc 采样器记录全机构
GCC 并发峰值。

每次演练在 runs/<id>/ 下落：
  meta.json                    结构化结果（峰值、令牌账、构建参数、复验结果）
  build.log                    完整构建日志（网页可看，也可直接 GET .../log）
  events.jsonl                 batchcc 写出的逐事件 JSONL
  materials/                   开工前留存的样例源码树 + 构建脚本（原样保留）
  materials-manifest.json      留存材料清单（相对仓库路径 / 大小 / SHA-256）
  workspace/                   普通演练实际编译用的工作区（留存材料的副本）
  collector-plugin.so          构建成功后保存的原始插件（含 -g 调试信息）
  reverify/<attempt-id>/       每次复验各自独立的日志与重建出的 .so

复验（reverify）沿用留存的材料与构建参数，在 *另一个绝对路径* 下的全新空
目录（默认系统临时目录）里重建；两份 .so 都带调试信息，并通过
``-ffile-prefix-map=<本次仓库根>/=`` 让 DWARF 只记录仓库相对路径
（``sample/src/...``），从而两个不同绝对路径下的产物仍可整文件字节一致。
网页列出两份文件的 SHA-256，只有逐字节相同才判定“复验通过”。
"""

from __future__ import annotations

import filecmp
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path

from flask import (
    Flask,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    send_from_directory,
    url_for,
)

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from procsampler import GccSampler  # noqa: E402

SAMPLE_DIR = ROOT / "sample"
TOOLS_DIR = ROOT / "tools"
RUNS_DIR = Path(os.environ.get("DRILL_RUNS_DIR", ROOT / "runs")).resolve()
RUNS_DIR.mkdir(parents=True, exist_ok=True)

# 复验用的“另一个绝对路径”根：默认系统临时目录下，与仓库和 bind-mount 的
# runs/ 完全分开；每次复验在它下面 mkdtemp 一个全新空目录。
REVERIFY_BASE = Path(
    os.environ.get("DRILL_REVERIFY_DIR")
    or (Path(tempfile.gettempdir()) / "collector-reverify")
).resolve()

# 两份 .so 共同的确定性参数：-g 保留调试信息；-ffile-prefix-map 在每次构建时
# 动态追加，把该次“仓库根绝对路径”前缀抹掉，得到仓库相对源码位置。
BASE_DRILL_CFLAGS = "-O0 -g -Wall"

# 留存的构建脚本（sample/Makefile 随样例树一起留存）。
MATERIAL_TOOLS = ["batchcc.py", "gen_sample.py", "procsampler.py"]

ATTEMPT_ID_RE = re.compile(r"^rv-[0-9]{8}-[0-9]{6}-[0-9a-f]{6,}$")

INTERNAL_RE = re.compile(
    r"INTERNAL:.*jobserver tokens|jobserver unavailable|should be \d+", re.IGNORECASE
)

app = Flask(__name__)

_active_lock = threading.Lock()
_active_id: str | None = None
_active_jobs: int | None = None

# run_id -> attempt_id：本进程内正在跑的复验（不占用普通演练的 _active_id，
# 因此复验期间仍可发起新的普通演练）。
_verify_lock = threading.Lock()
_active_verifies: dict[str, str] = {}

# meta.json 读改写串行化，避免构建线程 / 复验线程互相覆盖字段。
_meta_io_lock = threading.RLock()


# --------------------------------------------------------------------------- #
# 元数据读写 / 通用工具
# --------------------------------------------------------------------------- #
def meta_path(run_id: str) -> Path:
    return RUNS_DIR / run_id / "meta.json"


def load_meta(run_id: str) -> dict | None:
    mp = meta_path(run_id)
    if not mp.is_file():
        return None
    try:
        return json.loads(mp.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def save_meta(meta: dict) -> None:
    mp = meta_path(meta["id"])
    mp.parent.mkdir(parents=True, exist_ok=True)
    tmp = mp.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, mp)


def update_meta(run_id: str, mutator) -> dict | None:
    """在锁内做一次 read-modify-write；mutator(meta) 原地修改。"""
    with _meta_io_lock:
        meta = load_meta(run_id)
        if meta is None:
            return None
        mutator(meta)
        save_meta(meta)
        return meta


def list_runs(limit: int = 20) -> list[dict]:
    runs = []
    for child in RUNS_DIR.iterdir():
        if not child.is_dir():
            continue
        meta = load_meta(child.name)
        if meta:
            runs.append(meta)
    runs.sort(key=lambda m: m.get("started_ts", 0), reverse=True)
    return runs[:limit]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def display_path(path: Path) -> str:
    """尽量显示成仓库相对路径，否则给绝对路径。"""
    try:
        return str(Path(path).resolve().relative_to(ROOT))
    except (OSError, ValueError):
        return str(path)


def tail_text(path: Path, lines: int = 60) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return "\n".join(text.splitlines()[-lines:])


def tool_versions() -> dict[str, str]:
    def first_line(cmd: list[str]) -> str:
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            raw = out.stdout or out.stderr or ""
            return raw.splitlines()[0].strip()
        except Exception as exc:  # noqa: BLE001
            return f"unknown ({exc!r})"

    return {
        "make": first_line(["make", "--version"]),
        "gcc": first_line(["gcc", "--version"]),
        "python": sys.version.split()[0],
    }


def inspect_so_debug(path: Path, build_root: Path | None) -> dict:
    """轻量 ELF/字节检查：是否带调试段、是否记录仓库相对源码路径、
    是否泄漏了该次构建的绝对根路径。"""
    try:
        data = path.read_bytes()
    except OSError as exc:
        return {"error": repr(exc)}
    return {
        "has_debug_info_section": b".debug_info" in data,
        "has_debug_line_section": b".debug_line" in data,
        "records_repo_relative_sources": b"sample/src/" in data,
        "abs_build_root_leaked": (
            (str(build_root).encode() in data) if build_root is not None else None
        ),
    }


def parse_event_summaries(event_log: Path) -> list[dict]:
    summaries = []
    if not event_log.is_file():
        return summaries
    for line in event_log.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if rec.get("type") == "summary":
            summaries.append(rec)
    return summaries


def ensure_sample_sources() -> None:
    inc = SAMPLE_DIR / "src" / "normal" / "workload.inc"
    if not inc.is_file():
        subprocess.run(
            [sys.executable, str(ROOT / "tools" / "gen_sample.py"), str(SAMPLE_DIR / "src")],
            check=True,
            stdout=subprocess.DEVNULL,
        )


# --------------------------------------------------------------------------- #
# 原始材料留存 / 工作区物化
# --------------------------------------------------------------------------- #
def _ignore_build_dirs(_dir: str, names: list[str]) -> set[str]:
    return {
        n
        for n in names
        if n == "build" or n == "__pycache__" or n.endswith(".pyc")
    }


def retain_materials(rdir: Path) -> tuple[Path, list[dict]]:
    """开工前把样例源码树 + 构建脚本留存到 runs/<id>/materials/。

    materials/ 本身就是“仓库根”形状：sample/（含 Makefile 与 src）+ tools/。
    返回 (materials_dir, manifest_entries)。
    """
    mat = rdir / "materials"
    if mat.exists():
        shutil.rmtree(mat)
    mat.mkdir(parents=True)

    ensure_sample_sources()
    shutil.copytree(SAMPLE_DIR, mat / "sample", ignore=_ignore_build_dirs)

    (mat / "tools").mkdir(parents=True, exist_ok=True)
    for name in MATERIAL_TOOLS:
        src = TOOLS_DIR / name
        if src.is_file():
            shutil.copy2(src, mat / "tools" / name)

    entries: list[dict] = []
    for p in sorted(mat.rglob("*")):
        if p.is_file():
            entries.append(
                {
                    "path": p.relative_to(mat).as_posix(),
                    "size": p.stat().st_size,
                    "sha256": sha256_file(p),
                }
            )

    manifest = {
        "note": "普通演练开工前留存的原始输入：样例源码树 + 构建脚本",
        "created_iso": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "files": entries,
    }
    (rdir / "materials-manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return mat, entries


def materialize_repo(materials_dir: Path, dest: Path) -> None:
    """把留存材料复制进一个（新建的）空目录 dest，形成 sample/ + tools/。"""
    for child in sorted(materials_dir.iterdir()):
        if child.is_dir():
            shutil.copytree(child, dest / child.name, ignore=_ignore_build_dirs)
        elif child.is_file():
            shutil.copy2(child, dest / child.name)


def make_build_env(event_log: Path | None, cflags: str, fail: bool) -> dict:
    env = os.environ.copy()
    # 关键：不要让 Web 服务自身的 MAKEFLAGS 泄漏给演练 make，
    # 每次演练都由这个顶层 make 自建全新的管道 jobserver。
    env.pop("MAKEFLAGS", None)
    env.pop("MFLAGS", None)
    if event_log is not None:
        env["BATCHCC_EVENT_LOG"] = str(event_log)
    env["PYTHONUNBUFFERED"] = "1"
    # ?= 赋值：环境里的 DRILL_CFLAGS 会成为 Makefile 的默认值。
    env["DRILL_CFLAGS"] = cflags
    if fail:
        env["FAIL"] = "1"
    return env


# --------------------------------------------------------------------------- #
# 普通演练构建（从留存材料的工作区编译，并保存原始 .so）
# --------------------------------------------------------------------------- #
def run_build(run_id: str, jobs: int, fail: bool) -> None:
    global _active_id, _active_jobs
    rdir = (RUNS_DIR / run_id).resolve()
    log_path = rdir / "build.log"
    event_log = rdir / "events.jsonl"

    update_meta(
        run_id,
        lambda m: m.update(
            {
                "jobs": jobs,
                "fail": fail,
                "status": "running",
                "started_ts": time.time(),
                "started_iso": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
        ),
    )

    sampler: GccSampler | None = None
    try:
        # 1) 开工前先留存原始材料。
        mat_dir, manifest = retain_materials(rdir)

        # 2) “用这份材料编译”：把留存材料复制到本次演练专属工作区再 make，
        #    各次演练的中间产物因此也互不覆盖。
        ws = (rdir / "workspace").resolve()
        if ws.exists():
            shutil.rmtree(ws)
        ws.mkdir(parents=True)
        materialize_repo(mat_dir, ws)

        cflags = f"{BASE_DRILL_CFLAGS} -ffile-prefix-map={ws}/="
        env = make_build_env(event_log, cflags, fail)
        cmd = ["make", "-C", str(ws / "sample"), f"-j{jobs}", "all"]

        build_params = {
            "cmd": cmd,
            "jobs": jobs,
            "fail_injection": fail,
            "cflags": cflags + ("  (+ Makefile via FAIL=1 adds -DDRILL_INJECT_FAILURE=1)" if fail else ""),
            "debug_info": "-g (both .so keep DWARF debug sections)",
            "path_policy": (
                f"-ffile-prefix-map={ws}/=  ->  DWARF source locations are "
                "repository-relative (sample/src/...)"
            ),
            "prefix_map": {"from_abs_repo_root": str(ws), "to": ""},
            "workspace": str(ws),
            "materials_dir": str(mat_dir),
            "tool_versions": tool_versions(),
        }
        update_meta(
            run_id,
            lambda m: m.update(
                {
                    "build_params": build_params,
                    "materials_dir": str(mat_dir),
                    "materials_files": len(manifest),
                    "materials_manifest": manifest,
                }
            ),
        )
        # 同样在 run 目录落一份独立的构建参数文件，方便不读 meta.json 的核对。
        (rdir / "build-params.json").write_text(
            json.dumps(build_params, ensure_ascii=False, indent=2), encoding="utf-8"
        )

        t0 = time.monotonic()
        with open(log_path, "wb") as logf:
            header = "$ " + " ".join(cmd) + (" FAIL=1" if fail else "") + "\n"
            logf.write(header.encode())
            logf.write(
                f"# materials retained at {mat_dir} ({len(manifest)} files)\n".encode()
            )
            logf.write(f"# DRILL_CFLAGS={cflags}\n".encode())
            logf.flush()
            # 先启动 make，再以它的 pid 为根采样“本次构建子树”内的 GCC，
            # 避免把共享宿主机上无关的 gcc 误计进来。
            proc = subprocess.Popen(cmd, stdout=logf, stderr=subprocess.STDOUT, env=env)
            sampler = GccSampler(interval=0.02, root_pid=proc.pid)
            sampler.start()
            rc = proc.wait()
            sampler.stop()
        duration = round(time.monotonic() - t0, 2)

        text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
        token_errors = [ln.strip() for ln in text.splitlines() if INTERNAL_RE.search(ln)]
        summaries = parse_event_summaries(event_log)
        borrow_ok = all(
            s.get("borrowed_tokens") == s.get("returned_tokens") for s in summaries
        )
        failure_seen = "DRILL FAILURE" in text
        so_in_ws = ws / "sample" / "build" / "collector-plugin.so"
        so_exists = so_in_ws.is_file()
        cap_violated = bool(sampler and sampler.peak > jobs)

        # 成功后把原始 .so 保存到 runs/<id>/collector-plugin.so。
        original_so = None
        if rc == 0 and so_exists:
            saved_so = rdir / "collector-plugin.so"
            shutil.copy2(so_in_ws, saved_so)
            original_so = {
                "artifact": "collector-plugin.so",
                "path": str(saved_so),
                "display_path": display_path(saved_so),
                "download_url": f"/runs/{run_id}/so",
                "size": saved_so.stat().st_size,
                "sha256": sha256_file(saved_so),
                "debug_check": inspect_so_debug(saved_so, ws),
            }
            # 顺手在老位置 sample/build 留一份最新 .so，保持旧的可观察习惯。
            try:
                live_build = SAMPLE_DIR / "build"
                live_build.mkdir(parents=True, exist_ok=True)
                shutil.copy2(saved_so, live_build / "collector-plugin.so")
            except OSError:
                pass

        if fail:
            if rc != 0 and failure_seen and not token_errors and not cap_violated:
                verdict = "injected_failure_ok"
            elif cap_violated:
                verdict = "cap_violation"
            elif token_errors:
                verdict = "token_error"
            else:
                verdict = "unexpected_failure"
        else:
            if rc == 0 and so_exists and original_so and not token_errors and not cap_violated:
                verdict = "success"
            elif cap_violated:
                verdict = "cap_violation"
            elif token_errors:
                verdict = "token_error"
            else:
                verdict = "unexpected_failure"

        peak = sampler.peak if sampler else None
        terminal = {
            "status": "done",
            "exit_code": rc,
            "duration_s": duration,
            "peak_gcc": peak,
            "peak_at_ms": sampler.peak_at_ms if sampler else None,
            "peak_detail": sampler.peak_detail if sampler else [],
            "series": sampler.series if sampler else [],
            "cap_violated": cap_violated,
            "token_sanity_ok": not token_errors,
            "token_errors": token_errors,
            "borrow_return_ok": borrow_ok,
            "failure_seen": failure_seen,
            "so_exists": so_exists,
            "summaries": summaries,
            "verdict": verdict,
            "original_so": original_so,
            "original_sha256": original_so["sha256"] if original_so else None,
        }
        update_meta(run_id, lambda m: m.update(terminal))
    except Exception as exc:  # noqa: BLE001 - 页面要能看到启动失败
        error_repr = repr(exc)
        update_meta(
            run_id,
            lambda m: m.update(
                {
                    "status": "done",
                    "exit_code": -1,
                    "verdict": "server_error",
                    "error": error_repr,
                }
            ),
        )
    finally:
        update_meta(run_id, lambda m: m.update({"finished_ts": time.time()}))
        with _active_lock:
            _active_id = None
            _active_jobs = None


# --------------------------------------------------------------------------- #
# 复验：用留存材料 + 参数，在另一个绝对路径的空目录重建并逐字节比对
# --------------------------------------------------------------------------- #
def _upsert_verification(run_id: str, rec: dict) -> None:
    def mutator(m: dict) -> None:
        lst = m.setdefault("verifications", [])
        for i, old in enumerate(lst):
            if old.get("attempt_id") == rec.get("attempt_id"):
                lst[i] = rec
                break
        else:
            lst.append(rec)
        # 最新一次同时放在 verification / reverify 两个键下，方便不同命名习惯。
        m["verification"] = rec
        m["reverify"] = rec

    update_meta(run_id, mutator)


def _verify_guard(run_id: str, attempt_id: str) -> None:
    try:
        run_reverify(run_id, attempt_id)
    finally:
        # 额外维护一对“最近一次复验”的稳定路径，方便脚本 / 人工查找；
        # 每次尝试自己的 reverify/<attempt_id>/ 目录与产物仍完整保留、互不覆盖。
        try:
            rdir = RUNS_DIR / run_id
            adir = rdir / "reverify" / attempt_id
            vdir = rdir / "reverify"
            if (adir / "verify.log").is_file():
                shutil.copy2(adir / "verify.log", vdir / "verify.log")
            if (adir / "collector-plugin.so").is_file():
                shutil.copy2(adir / "collector-plugin.so", vdir / "collector-plugin.so")
        except OSError:
            pass
        with _verify_lock:
            if _active_verifies.get(run_id) == attempt_id:
                _active_verifies.pop(run_id, None)


def run_reverify(run_id: str, attempt_id: str) -> None:
    rdir = (RUNS_DIR / run_id).resolve()
    adir = rdir / "reverify" / attempt_id
    adir.mkdir(parents=True, exist_ok=True)
    log_path = adir / "verify.log"
    so_saved = adir / "collector-plugin.so"
    log_url = f"/runs/{run_id}/reverify/{attempt_id}/log"
    so_url = f"/runs/{run_id}/reverify/{attempt_id}/so"

    rec: dict = {
        "kind": "reverify",
        "attempt_id": attempt_id,
        "status": "running",
        "ok": None,
        "passed": None,
        "started_ts": time.time(),
        "started_iso": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "log_url": log_url,
        "so_url": so_url,
        "log_available": False,
        "so_available": False,
    }
    _upsert_verification(run_id, rec)

    def finish(status: str, reason: str, **extra) -> dict:
        rec.update(
            {
                "status": status,
                "ok": status == "passed",
                "passed": status == "passed",
                "reason": reason,
                "finished_ts": time.time(),
                "finished_iso": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
        )
        rec.update(extra)
        _upsert_verification(run_id, rec)
        return rec

    meta = load_meta(run_id) or {}

    # ---- 原始构建结果必须还在（复验失败 / 缺材料时也绝不删它）----
    orig_so = rdir / "collector-plugin.so"
    if meta.get("verdict") != "success" or not orig_so.is_file():
        reason = (
            "没有可核对的原始成功构建产物（meta.verdict="
            f"{meta.get('verdict')!r}，collector-plugin.so 存在={orig_so.is_file()}）。"
            "原始构建记录仍保留。"
        )
        finish("missing_original", reason)
        return

    orig_sha = sha256_file(orig_so)
    rec.update(
        {
            "original_sha256": orig_sha,
            "original_size": orig_so.stat().st_size,
            "original_so_url": f"/runs/{run_id}/so",
        }
    )
    _upsert_verification(run_id, rec)

    # ---- 检查留存材料是否齐全 ----
    mat_dir = rdir / "materials"
    manifest = meta.get("materials_manifest") or []
    if not mat_dir.is_dir():
        finish(
            "missing_materials",
            f"缺少原始材料：材料目录已不存在：{mat_dir}（可能被删除或移动）。"
            "无法按原输入重建；原始构建结果与 collector-plugin.so 原样保留。",
            materials_dir=str(mat_dir),
        )
        return

    missing: list[str] = []
    if manifest:
        for entry in manifest:
            rel = entry.get("path", "")
            if not (mat_dir / rel).is_file():
                missing.append(rel)
    else:
        # 兼容没有清单的旧记录。
        for rel in ("sample/Makefile", "tools/batchcc.py"):
            if not (mat_dir / rel).is_file():
                missing.append(rel)

    if missing:
        preview = "\n".join("  - " + m for m in missing[:20])
        more = f"\n  …另有 {len(missing) - 20} 项" if len(missing) > 20 else ""
        finish(
            "missing_materials",
            f"缺少 {len(missing)} 项原始材料，无法按原输入重建：\n{preview}{more}\n"
            "原始构建结果与 collector-plugin.so 原样保留。",
            materials_dir=str(mat_dir),
            missing_files=missing,
        )
        return

    # 材料被改动只作为警告：仍尝试真实重建，让“复验构建失败”走真实编译失败路径。
    warnings: list[str] = []
    for entry in manifest:
        rel = entry.get("path", "")
        p = mat_dir / rel
        if p.is_file():
            try:
                if entry.get("sha256") and sha256_file(p) != entry["sha256"]:
                    warnings.append(f"材料与留存时的 SHA-256 不符（疑似被改动）：{rel}")
            except OSError:
                pass

    # ---- 在另一个绝对路径下创建全新空目录并物化材料 ----
    try:
        REVERIFY_BASE.mkdir(parents=True, exist_ok=True)
        rebuild_dir = Path(
            tempfile.mkdtemp(prefix=f"rv-{run_id}-", dir=str(REVERIFY_BASE))
        ).resolve()
        materialize_repo(mat_dir, rebuild_dir)
    except Exception as exc:  # noqa: BLE001
        finish("failed", f"准备复验目录失败：{exc!r}", material_warnings=warnings)
        return

    jobs = int(meta.get("jobs") or (meta.get("build_params") or {}).get("jobs") or 2)
    fail = bool(meta.get("fail", False))
    cflags = f"{BASE_DRILL_CFLAGS} -ffile-prefix-map={rebuild_dir}/="
    env = make_build_env(None, cflags, fail)
    cmd = ["make", "-C", str(rebuild_dir / "sample"), f"-j{jobs}", "all"]

    rec.update(
        {
            "rebuild_dir": str(rebuild_dir),
            "cmd": cmd,
            "jobs": jobs,
            "cflags": cflags,
            "material_warnings": warnings,
        }
    )
    _upsert_verification(run_id, rec)

    # ---- 沿用原参数真实重建 ----
    t0 = time.monotonic()
    rc: int | None = None
    try:
        with open(log_path, "wb") as logf:
            logf.write(("$ " + " ".join(cmd) + (" FAIL=1" if fail else "") + "\n").encode())
            logf.write(f"# fresh empty dir: {rebuild_dir}\n".encode())
            logf.write(f"# DRILL_CFLAGS={cflags}\n".encode())
            if warnings:
                logf.write(("# WARNING: " + "; ".join(warnings) + "\n").encode())
            logf.flush()
            proc = subprocess.Popen(
                cmd,
                stdout=logf,
                stderr=subprocess.STDOUT,
                env=env,
                start_new_session=True,
            )
            try:
                rc = proc.wait(timeout=900)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(proc.pid), 15)
                except (ProcessLookupError, PermissionError):
                    proc.kill()
                rc = proc.wait()
                logf.write(b"\n[reverify] build timed out after 900s\n")
    except Exception as exc:  # noqa: BLE001
        finish(
            "failed",
            f"启动复验构建失败：{exc!r}",
            rebuild_dir=str(rebuild_dir) if "rebuild_dir" in locals() else None,
            log_excerpt=tail_text(log_path),
            log_url=log_url,
            log_available=log_path.is_file(),
        )
        return

    duration = round(time.monotonic() - t0, 2)
    rebuilt_so_build = rebuild_dir / "sample" / "build" / "collector-plugin.so"
    log_excerpt = tail_text(log_path, 80)

    if rc != 0 or not rebuilt_so_build.is_file():
        finish(
            "failed",
            f"复验构建失败：make 退出码 {rc}，未生成 collector-plugin.so。"
            "失败详情见复验日志；原始构建结果与 collector-plugin.so 保留不变。",
            exit_code=rc,
            duration_s=duration,
            so_exists=rebuilt_so_build.is_file(),
            log_excerpt=log_excerpt,
            log_available=log_path.is_file(),
        )
        return

    # ---- 保存重建产物并逐字节比对 ----
    shutil.copy2(rebuilt_so_build, so_saved)
    rebuilt_sha = sha256_file(so_saved)
    orig_sha_now = sha256_file(orig_so)  # 重新读盘，不信任缓存
    same_bytes = filecmp.cmp(orig_so, so_saved, shallow=False)
    sha_match = orig_sha_now == rebuilt_sha
    passed = bool(same_bytes and sha_match)

    orig_debug = (meta.get("original_so") or {}).get("debug_check")
    rebuilt_debug = inspect_so_debug(so_saved, rebuild_dir)

    if passed:
        reason = "复验通过：两份 collector-plugin.so 的 SHA-256 相同，整文件逐字节一致。"
    else:
        reason = (
            "复验未通过：两份 collector-plugin.so 的 SHA-256 不一致"
            f"（sha256_match={sha_match}, bytes_identical={same_bytes}）。"
        )

    finish(
        "passed" if passed else "mismatch",
        reason,
        exit_code=rc,
        duration_s=duration,
        original_sha256=orig_sha_now,
        rebuilt_sha256=rebuilt_sha,
        sha256_match=sha_match,
        bytes_identical=same_bytes,
        original_size=orig_so.stat().st_size,
        rebuilt_size=so_saved.stat().st_size,
        rebuilt_so_path=str(so_saved),
        rebuilt_so_display_path=display_path(so_saved),
        original_debug_check=orig_debug,
        rebuilt_debug_check=rebuilt_debug,
        log_excerpt=None,
        log_available=True,
        so_available=True,
    )


# --------------------------------------------------------------------------- #
# 路由
# --------------------------------------------------------------------------- #
@app.route("/healthz")
def healthz():
    return {"ok": True}


@app.route("/")
def index():
    with _active_lock:
        active = {"id": _active_id, "jobs": _active_jobs} if _active_id else None
    return render_template("index.html", runs=list_runs(), active=active)


@app.route("/build", methods=["POST"])
def start_build():
    jobs_raw = request.form.get("jobs", "2")
    try:
        jobs = int(jobs_raw)
    except ValueError:
        jobs = 2
    if jobs not in (2, 4):
        jobs = 2

    fail = request.form.get("fail") in ("1", "on", "true", "yes")

    global _active_id, _active_jobs
    with _active_lock:
        if _active_id is not None:
            return redirect(url_for("run_detail", run_id=_active_id))
        run_id = datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]
        (RUNS_DIR / run_id).mkdir(parents=True, exist_ok=True)
        _active_id = run_id
        _active_jobs = jobs

    meta = {"id": run_id, "status": "queued", "jobs": jobs, "fail": fail}
    save_meta(meta)
    t = threading.Thread(target=run_build, args=(run_id, jobs, fail), daemon=True)
    t.start()
    return redirect(url_for("run_detail", run_id=run_id))


@app.route("/runs/<run_id>")
def run_detail(run_id: str):
    meta = load_meta(run_id)
    if meta is None:
        abort(404)
    with _active_lock:
        is_active = _active_id == run_id
    with _verify_lock:
        verify_attempt = _active_verifies.get(run_id)
    verify_running = bool(verify_attempt) or (
        (meta.get("verification") or {}).get("status") == "running"
    )
    return render_template(
        "run.html",
        run=meta,
        is_active=is_active,
        verify_running=verify_running,
        verify_attempt=verify_attempt,
    )


@app.route("/api/runs/<run_id>")
def api_run(run_id: str):
    meta = load_meta(run_id)
    if meta is None:
        return jsonify({"error": "not found"}), 404
    with _active_lock:
        meta["is_active"] = _active_id == run_id
    with _verify_lock:
        meta["reverify_thread_active"] = _active_verifies.get(run_id)
    return jsonify(meta)


@app.route("/api/runs")
def api_runs():
    return jsonify(list_runs())


@app.route("/runs/<run_id>/log")
def run_log(run_id: str):
    if load_meta(run_id) is None:
        abort(404)
    lp = RUNS_DIR / run_id / "build.log"
    if not lp.is_file():
        return "(log not yet created)\n", 200, {"Content-Type": "text/plain; charset=utf-8"}
    return lp.read_text(encoding="utf-8", errors="replace"), 200, {
        "Content-Type": "text/plain; charset=utf-8"
    }


@app.route("/runs/<run_id>/so")
def download_original_so(run_id: str):
    if load_meta(run_id) is None:
        abort(404)
    so = RUNS_DIR / run_id / "collector-plugin.so"
    if not so.is_file():
        abort(404)
    return send_file(
        so,
        as_attachment=True,
        download_name=f"{run_id}.collector-plugin.so",
        mimetype="application/octet-stream",
    )


@app.route("/runs/<run_id>/reverify/<attempt_id>/log")
def reverify_log(run_id: str, attempt_id: str):
    if load_meta(run_id) is None or not ATTEMPT_ID_RE.match(attempt_id):
        abort(404)
    d = RUNS_DIR / run_id / "reverify" / attempt_id
    if not (d / "verify.log").is_file():
        return "(verify log not yet created)\n", 200, {
            "Content-Type": "text/plain; charset=utf-8"
        }
    return send_from_directory(
        d, "verify.log", mimetype="text/plain; charset=utf-8"
    )


@app.route("/runs/<run_id>/reverify/<attempt_id>/so")
def reverify_so(run_id: str, attempt_id: str):
    if load_meta(run_id) is None or not ATTEMPT_ID_RE.match(attempt_id):
        abort(404)
    d = RUNS_DIR / run_id / "reverify" / attempt_id
    if not (d / "collector-plugin.so").is_file():
        abort(404)
    return send_from_directory(
        d,
        "collector-plugin.so",
        as_attachment=True,
        download_name=f"{run_id}.{attempt_id}.collector-plugin.so",
        mimetype="application/octet-stream",
    )


# 同一个动作给出多种直观路径 / 方法别名，方便页面、脚本与不同命名习惯。
@app.route("/runs/<run_id>/reverify", methods=["GET", "POST"])
@app.route("/runs/<run_id>/verify", methods=["GET", "POST"])
@app.route("/runs/<run_id>/rebuild", methods=["POST"])
@app.route("/api/runs/<run_id>/reverify", methods=["POST"])
@app.route("/api/runs/<run_id>/verify", methods=["POST"])
def trigger_reverify(run_id: str):
    meta = load_meta(run_id)
    if meta is None:
        abort(404)

    wants_json = (
        request.path.startswith("/api/")
        or "application/json" in request.headers.get("Accept", "")
        or request.values.get("format") == "json"
    )

    with _verify_lock:
        attempt_id = _active_verifies.get(run_id)
        already = attempt_id is not None
        if not already:
            attempt_id = (
                "rv-"
                + datetime.now().strftime("%Y%m%d-%H%M%S")
                + "-"
                + uuid.uuid4().hex[:6]
            )
            _active_verifies[run_id] = attempt_id

    if not already:
        # 先同步落一个 running 记录，保证重定向回详情页时一定看得到“复验中”，
        # 前端据此开始轮询。
        _upsert_verification(
            run_id,
            {
                "kind": "reverify",
                "attempt_id": attempt_id,
                "status": "running",
                "ok": None,
                "passed": None,
                "started_ts": time.time(),
                "started_iso": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "log_url": f"/runs/{run_id}/reverify/{attempt_id}/log",
                "so_url": f"/runs/{run_id}/reverify/{attempt_id}/so",
            },
        )
        threading.Thread(
            target=_verify_guard, args=(run_id, attempt_id), daemon=True
        ).start()

    if wants_json:
        return (
            jsonify({"ok": True, "attempt_id": attempt_id, "status": "running"}),
            202 if not already else 200,
        )
    return redirect(url_for("run_detail", run_id=run_id) + "#verify")


def _mark_interrupted_on_boot() -> None:
    """服务重启后，把上次残留的 running/queued 标记为 interrupted。"""
    for meta in list_runs(limit=500):
        changed = False
        if meta.get("status") in ("running", "queued"):
            meta["status"] = "done"
            meta["verdict"] = "interrupted_by_server_restart"
            changed = True
        v = meta.get("verification")
        if isinstance(v, dict) and v.get("status") == "running":
            v["status"] = "interrupted"
            v["ok"] = False
            v["passed"] = False
            v["reason"] = "复验线程因服务重启中断，可重新点击“复验构建”。"
            for old in meta.get("verifications", []):
                if old.get("attempt_id") == v.get("attempt_id"):
                    old.update(v)
            meta["reverify"] = v
            changed = True
        if changed:
            save_meta(meta)


_mark_interrupted_on_boot()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    app.run(host="0.0.0.0", port=port, threaded=True)
