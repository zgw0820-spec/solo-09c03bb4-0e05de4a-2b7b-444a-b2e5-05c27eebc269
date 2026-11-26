#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""“复验构建”端到端核对（真实 HTTP + 真实 make/gcc，非 pytest 用例）。

用隔离的 DRILL_RUNS_DIR / DRILL_REVERIFY_DIR 启动 web/server.py，依次验证：
  A. 普通构建成功 -> 留存材料 + 保存原始 .so -> 复验通过（双 SHA-256 相同、
     逐字节一致、调试路径仓库相对、重建目录是另一个绝对路径）；
     复验进行中可以同时发起新的普通演练，两者产物互不覆盖。
  B. 删除留存材料 -> 复验给出 missing_materials 与原因，原构建结果/.so 保留。
  C. 篡改留存源码制造真实 #error -> 复验 failed 并给日志，原结果仍保留。

直接运行：python3 tests/reverify_e2e.py
"""

from __future__ import annotations

import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PORT = int(os.environ.get("E2E_PORT", "8791"))
HOST = "127.0.0.1"

STAMP = time.strftime("%Y%m%d-%H%M%S")
RUNS = Path(tempfile.gettempdir()) / f"e2e-runs-{STAMP}"
VBASE = Path(tempfile.gettempdir()) / f"e2e-reverify-{STAMP}"
RUNS.mkdir(parents=True)
VBASE.mkdir(parents=True)

PASS, FAIL = 0, 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  \033[32mPASS\033[0m {name}")
    else:
        FAIL += 1
        print(f"  \033[31mFAIL\033[0m {name}  {detail}")


def post(path: str, body: dict | None = None):
    data = urllib.parse.urlencode(body or {}).encode()
    conn = http.client.HTTPConnection(HOST, PORT, timeout=30)
    conn.request("POST", path, body=data,
                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    resp = conn.getresponse()
    loc = resp.getheader("Location")
    payload = resp.read()
    conn.close()
    return resp.status, loc, payload


def get(path: str):
    with urllib.request.urlopen(f"http://{HOST}:{PORT}{path}", timeout=30) as r:
        return r.status, r.read()


def api(run_id: str) -> dict:
    with urllib.request.urlopen(
        f"http://{HOST}:{PORT}/api/runs/{run_id}", timeout=30
    ) as r:
        return json.loads(r.read())


def wait_status(run_id: str, kind: str = "build", timeout: float = 240) -> dict:
    t0 = time.time()
    while time.time() - t0 < timeout:
        m = api(run_id)
        if kind == "build":
            if m.get("status") == "done":
                return m
        else:
            v = m.get("verification") or {}
            if v.get("status") not in ("running", "", None):
                return m
        time.sleep(0.7)
    raise TimeoutError(f"timeout waiting {kind} for {run_id}")


def wait_health(proc, timeout=40):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if proc.poll() is not None:
            raise RuntimeError("server exited early")
        try:
            with urllib.request.urlopen(
                f"http://{HOST}:{PORT}/healthz", timeout=2
            ) as r:
                if r.status == 200:
                    return
        except OSError:
            time.sleep(0.4)
    raise TimeoutError("server did not become healthy")


def run_dir(run_id: str) -> Path:
    return RUNS / run_id


def main() -> int:
    env = os.environ.copy()
    env["DRILL_RUNS_DIR"] = str(RUNS)
    env["DRILL_REVERIFY_DIR"] = str(VBASE)
    env["PORT"] = str(PORT)
    env["PYTHONUNBUFFERED"] = "1"
    logf = open("/tmp/e2e-server.log", "wb")
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "web" / "server.py")],
        cwd=str(ROOT), env=env, stdout=logf, stderr=subprocess.STDOUT,
    )
    try:
        wait_health(proc)
        print(f"server up on :{PORT}; RUNS={RUNS}; VBASE={VBASE}")

        # ---------------- A. happy path + concurrency ----------------
        print("\n[A] normal build -> reverify pass (+ concurrent drill)")
        st, loc, _ = post("/build", {"jobs": "2"})
        check("POST /build -> 302", st == 302, f"status={st}")
        runA = loc.rstrip("/").split("/")[-1]
        mA = wait_status(runA)
        check("build A verdict=success", mA.get("verdict") == "success",
              str(mA.get("verdict")) + " " + str(mA.get("error", "")))

        rdirA = run_dir(runA)
        orig_so = rdirA / "collector-plugin.so"
        check("original collector-plugin.so saved", orig_so.is_file())
        sha_orig = mA.get("original_so", {}).get("sha256", "")
        check("original sha256 recorded (64 hex)",
              len(sha_orig) == 64 and all(c in "0123456789abcdef" for c in sha_orig),
              sha_orig)
        check("materials/sample/Makefile retained",
              (rdirA / "materials" / "sample" / "Makefile").is_file())
        check("materials sample C tree retained",
              len(list((rdirA / "materials" / "sample" / "src").rglob("*.c"))) >= 13)
        check("materials/tools/batchcc.py retained",
              (rdirA / "materials" / "tools" / "batchcc.py").is_file())
        check("materials manifest written",
              (rdirA / "materials-manifest.json").is_file()
              and len(mA.get("materials_manifest", [])) >= 15)
        check("build params recorded",
              bool(mA.get("build_params", {}).get("prefix_map")))
        check("build-params.json saved", (rdirA / "build-params.json").is_file())
        check("top-level original_sha256", mA.get("original_sha256") == sha_orig)

        # kick reverify, then immediately start another normal drill
        st, locV, _ = post(f"/runs/{runA}/reverify")
        check("POST reverify -> 302", st == 302, f"status={st}")
        time.sleep(0.4)
        st2, locB, _ = post("/build", {"jobs": "2"})
        runB = locB.rstrip("/").split("/")[-1] if locB else ""
        check("normal drill allowed during reverify (new run, not redirect-to-A)",
              st2 == 302 and runB and runB != runA, f"status={st2} loc={locB}")

        mA2 = wait_status(runA, "verify")
        v = mA2.get("verification") or {}
        check("reverify status=passed", v.get("status") == "passed",
              f"{v.get('status')}: {v.get('reason','')}")
        check("two sha256 equal",
              v.get("original_sha256") == sha_orig
              and v.get("rebuilt_sha256") == sha_orig
              and v.get("sha256_match") is True)
        check("whole-file bytes identical flag", v.get("bytes_identical") is True)

        rebuild_dir = Path(v.get("rebuild_dir", "/nonexistent"))
        check("rebuild dir is under another absolute base",
              str(rebuild_dir).startswith(str(VBASE))
              and str(rebuild_dir) != str(rdirA)
              and not str(rebuild_dir).startswith(str(rdirA)),
              str(rebuild_dir))
        check("rebuild dir was created empty-then-materialized",
              (rebuild_dir / "sample" / "Makefile").is_file())

        vso = rdirA / "reverify" / v["attempt_id"] / "collector-plugin.so"
        check("rebuilt .so copied into run artifacts", vso.is_file())
        if orig_so.is_file() and vso.is_file():
            check("files actually byte-equal on disk",
                  orig_so.read_bytes() == vso.read_bytes())
            data = vso.read_bytes()
            check(".debug_info retained", b".debug_info" in data)
            check("repo-relative source path in .so", b"sample/src/alpha/" in data)
            check("rebuild abs path NOT leaked into .so",
                  str(rebuild_dir).encode() not in data)
            check("original workspace abs path NOT leaked into original .so",
                  str((rdirA / "workspace").resolve()).encode()
                  not in orig_so.read_bytes())

        # detail HTML (raw, no JS) lists both hashes + pass wording
        _, html = get(f"/runs/{runA}")
        text = html.decode("utf-8", "replace")
        check("HTML lists original sha256", sha_orig in text)
        check("HTML lists rebuilt sha256", v.get("rebuilt_sha256", "x") in text)
        check("HTML shows pass wording", "复验通过" in text)
        check("HTML has 复验构建 button", "复验构建" in text)

        # artifact downloads
        s1, b1 = get(f"/runs/{runA}/so")
        check("GET original .so 200 + bytes", s1 == 200 and b1 == orig_so.read_bytes())
        s2, b2 = get(v["so_url"])
        check("GET reverify .so 200 + bytes", s2 == 200 and b2 == vso.read_bytes())
        s3, lb = get(v["log_url"])
        check("GET verify log 200", s3 == 200 and b"make" in lb)

        # concurrent drill B finishes independently with own artifacts
        mB = wait_status(runB)
        check("concurrent drill B success", mB.get("verdict") == "success",
              str(mB.get("verdict")))
        check("run B has own saved .so", (run_dir(runB) / "collector-plugin.so").is_file())
        check("run A artifacts still present after B",
              orig_so.is_file() and (rdirA / "build.log").is_file()
              and (rdirA / "events.jsonl").is_file())

        # ---------------- B. missing materials ----------------
        print("\n[B] missing materials -> explained, original kept")
        shutil.rmtree(rdirA / "materials")
        st, _, _ = post(f"/runs/{runA}/reverify")
        check("POST reverify after delete -> 302 (not 500)", st == 302)
        mMiss = wait_status(runA, "verify")
        vMiss = mMiss.get("verification") or {}
        check("status=missing_materials",
              vMiss.get("status") == "missing_materials", str(vMiss.get("status")))
        check("reason explains missing material",
              "缺少原始材料" in (vMiss.get("reason") or ""))
        check("original verdict still success in meta",
              mMiss.get("verdict") == "success")
        check("original .so retained on disk",
              orig_so.is_file() and sha256_of(orig_so) == sha_orig)
        _, htmlMiss = get(f"/runs/{runA}")
        tMiss = htmlMiss.decode("utf-8", "replace")
        check("HTML explains missing materials", "缺少原始材料" in tMiss)
        check("HTML still lists original sha", sha_orig in tMiss)

        # ---------------- C. tampered material -> real build failure ----
        print("\n[C] tampered material -> reverify build failure")
        st, locC, _ = post("/build", {"jobs": "2"})
        runC = locC.rstrip("/").split("/")[-1]
        mC = wait_status(runC)
        check("build C success", mC.get("verdict") == "success",
              str(mC.get("verdict")))
        rdirC = run_dir(runC)
        target = rdirC / "materials" / "sample" / "src" / "normal" / "loader.c"
        with open(target, "a", encoding="utf-8") as f:
            f.write('\n#error "TAMPERED_REVERIFY_FAILURE_XYZ"\n')
        st, _, _ = post(f"/runs/{runC}/reverify")
        check("POST reverify tampered -> 302", st == 302)
        mFail = wait_status(runC, "verify")
        vFail = mFail.get("verification") or {}
        check("reverify status=failed", vFail.get("status") == "failed",
              str(vFail.get("status")))
        check("non-zero exit recorded", bool(vFail.get("exit_code")))
        check("failure reason text", "复验构建失败" in (vFail.get("reason") or ""))
        check("tamper hash warning recorded",
              any("loader.c" in w for w in (vFail.get("material_warnings") or [])))
        slog = ""
        if vFail.get("log_url"):
            _, lb = get(vFail["log_url"])
            slog = lb.decode("utf-8", "replace")
        check("verify log contains injected #error marker",
              "TAMPERED_REVERIFY_FAILURE_XYZ" in slog or "error" in slog.lower())
        origC = rdirC / "collector-plugin.so"
        check("original build result retained after failed reverify",
              mFail.get("verdict") == "success" and origC.is_file())
        _, htmlFail = get(f"/runs/{runC}")
        check("HTML shows reverify failure + keeps original",
              "复验构建失败" in htmlFail.decode("utf-8", "replace")
              and mC["original_so"]["sha256"] in htmlFail.decode("utf-8", "replace"))

        print(f"\n==== E2E RESULT: {PASS} passed, {FAIL} failed ====")
        return 1 if FAIL else 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        logf.close()
        if FAIL:
            print("---- server log tail ----")
            print(Path("/tmp/e2e-server.log").read_text(errors="replace")[-4000:])


def sha256_of(p: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    h.update(p.read_bytes())
    return h.hexdigest()


if __name__ == "__main__":
    raise SystemExit(main())
