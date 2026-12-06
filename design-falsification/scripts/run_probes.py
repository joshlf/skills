#!/usr/bin/env python3
"""Deterministic batch-manifest Stage-3 probe runner (probe-manifest/1, Python 3.8+ stdlib).

Executes independent Stage-3 probe scripts and paired negative controls declared in
a strict RFC-8259 probe-manifest/1 JSON file with:
  - Fail-closed DAG cycle detection, path-traversal ('..') and symlink confinement
  - Per-io_class concurrency caps (pure_local <= 6, shared_cli_readonly <= 3, heavy_build <= 4)
  - Host-load throttling (load_1m > 0.85 * ncpu -> concurrency = 1)
  - Optional host-global flock slot pool (--slots-dir / --slots-file)
  - Isolated per-probe tempfile.TemporaryDirectory() scratch and SHA-256 receipts
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import tempfile
import threading
import time

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import _contract_policy as cp  # noqa: E402

MANIFEST_ALLOWED_KEYS = {
    "schema_version",
    "epoch",
    "round",
    "max_concurrency",
    "max_shared_cli_concurrency",
    "default_timeout_sec",
    "probes",
}
PROBE_SPEC_ALLOWED_KEYS = {
    "id",
    "assumption_id",
    "script_path",
    "args",
    "io_class",
    "timeout_sec",
    "depends_on",
    "negative_control_script",
    "negative_control_args",
}
VALID_IO_CLASSES = {"pure_local", "shared_cli_readonly", "heavy_build"}
DEFAULT_MAX_CONCURRENCY = 6
DEFAULT_MAX_SHARED_CLI = 3
DEFAULT_MAX_HEAVY_BUILD = 4
DEFAULT_TIMEOUT_SEC = 180
DEFAULT_LOAD_RATIO = 0.85
DEFAULT_HOST_SLOTS = 12


def _sha256_bytes(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def get_load_1m():
    """Read 1-minute host load average from /proc/loadavg or os.getloadavg()."""
    proc_load = Path("/proc/loadavg")
    if proc_load.is_file():
        try:
            parts = proc_load.read_text(encoding="utf-8").split()
            if parts:
                return float(parts[0])
        except (OSError, ValueError):
            pass
    if hasattr(os, "getloadavg"):
        try:
            return float(os.getloadavg()[0])
        except OSError:
            pass
    return 0.0


class HostSlotPool:
    """Host-global flock slot pool bounding concurrent local probe subprocesses across processes."""

    def __init__(self, slots_path, max_slots=DEFAULT_HOST_SLOTS):
        self.slots_path = Path(slots_path) if slots_path else None
        self.max_slots = max(1, int(max_slots))

    def acquire(self):
        if self.slots_path is None or fcntl is None:
            return None
        slot_dir = self.slots_path if self.slots_path.suffix == "" else self.slots_path.with_suffix(".d")
        slot_dir.mkdir(parents=True, exist_ok=True)
        while True:
            for idx in range(self.max_slots):
                sf = slot_dir / ("slot_%02d.lock" % idx)
                fh = open(sf, "a+b")
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return fh
                except BlockingIOError:
                    fh.close()
            time.sleep(0.02)

    @staticmethod
    def release(handle):
        if handle is None:
            return
        try:
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        finally:
            handle.close()


def _resolve_confined_script(script_rel, run_dir, suite_root, label):
    """Confine probe/NC script strictly under eval/suite/ with zero '..' traversal or symlink escape."""
    if not cp.non_empty_str(script_rel):
        raise ValueError("%s: missing or empty script path" % label)
    if "\x00" in script_rel or "\\" in script_rel:
        raise ValueError("%s: invalid characters in script path %r" % (label, script_rel))
    if script_rel.startswith("/"):
        raise ValueError("%s: absolute script path %r is forbidden (must be relative under eval/suite/)" % (label, script_rel))
    pp = PurePosixPath(script_rel)
    parts = pp.parts
    if ".." in parts:
        raise ValueError("%s: path traversal '..' forbidden in %r" % (label, script_rel))
    if len(parts) >= 3 and parts[0] == "eval" and parts[1] == "suite":
        candidate = run_dir / Path(*parts)
    else:
        raise ValueError("%s: script path %r must be strictly confined under eval/suite/" % (label, script_rel))
    if not (candidate.exists() or candidate.is_symlink()):
        raise ValueError("%s: script not found: %s" % (label, script_rel))
    if not cp.is_path_within(candidate, suite_root):
        raise ValueError("%s: script path %r escapes eval/suite/ via symlink" % (label, script_rel))
    try:
        st = candidate.stat()
    except OSError as exc:
        raise ValueError("%s: cannot stat script %r (%s)" % (label, script_rel, exc))
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("%s: script %r is not a regular file" % (label, script_rel))
    return candidate


def validate_manifest(manifest_obj, run_dir):
    """Validate probe-manifest/1 strictly, detecting cycles, traversal, and escaping symlinks."""
    if not isinstance(manifest_obj, dict):
        raise ValueError("Manifest root must be a JSON object")
    unk_top = sorted(set(manifest_obj.keys()) - MANIFEST_ALLOWED_KEYS)
    if unk_top:
        raise ValueError("Manifest contains unknown top-level key(s): %s" % ", ".join(unk_top))
    if manifest_obj.get("schema_version") != cp.PROBE_MANIFEST_SCHEMA_VERSION:
        raise ValueError(
            "Manifest schema_version must be %r (got %r)"
            % (cp.PROBE_MANIFEST_SCHEMA_VERSION, manifest_obj.get("schema_version"))
        )

    max_conc = manifest_obj.get("max_concurrency", DEFAULT_MAX_CONCURRENCY)
    if not cp.is_strict_int(max_conc) or not (1 <= max_conc <= 16):
        raise ValueError("Manifest max_concurrency must be strict integer in 1..16 (got %r)" % (max_conc,))

    max_shared = manifest_obj.get("max_shared_cli_concurrency", DEFAULT_MAX_SHARED_CLI)
    if not cp.is_strict_int(max_shared) or not (1 <= max_shared <= 16):
        raise ValueError("Manifest max_shared_cli_concurrency must be strict integer in 1..16 (got %r)" % (max_shared,))

    default_timeout = manifest_obj.get("default_timeout_sec", DEFAULT_TIMEOUT_SEC)
    if not cp.is_strict_int(default_timeout) or not (1 <= default_timeout <= 900):
        raise ValueError("Manifest default_timeout_sec must be strict integer in 1..900 (got %r)" % (default_timeout,))

    raw_probes = manifest_obj.get("probes")
    if not isinstance(raw_probes, list) or len(raw_probes) == 0:
        raise ValueError("Manifest requires a non-empty 'probes' list")

    suite_root = (run_dir / "eval" / "suite").resolve()
    probes_by_id = {}
    ordered_probes = []

    for idx, p in enumerate(raw_probes):
        if not isinstance(p, dict):
            raise ValueError("probes[%d] must be a JSON object" % idx)
        unk_p = sorted(set(p.keys()) - PROBE_SPEC_ALLOWED_KEYS)
        if unk_p:
            raise ValueError("probes[%d] contains unknown key(s): %s" % (idx, ", ".join(unk_p)))
        pid = p.get("id")
        if not cp.non_empty_str(pid):
            raise ValueError("probes[%d] requires non-empty string 'id'" % idx)
        if pid in probes_by_id:
            raise ValueError("Duplicate probe id %r in manifest" % (pid,))

        io_cls = p.get("io_class", "pure_local")
        if not cp.in_set(io_cls, VALID_IO_CLASSES):
            raise ValueError("Probe %s invalid io_class %r (expected one of %s)" % (pid, io_cls, sorted(VALID_IO_CLASSES)))

        tsec = p.get("timeout_sec", default_timeout)
        if not cp.is_strict_int(tsec) or not (1 <= tsec <= 900):
            raise ValueError("Probe %s timeout_sec must be strict integer in 1..900 (got %r)" % (pid, tsec))

        pargs = p.get("args", [])
        if not isinstance(pargs, list) or not all(isinstance(x, str) for x in pargs):
            raise ValueError("Probe %s args must be a list of strings" % pid)

        deps = p.get("depends_on", [])
        if not isinstance(deps, list) or not all(cp.non_empty_str(d) for d in deps):
            raise ValueError("Probe %s depends_on must be a list of non-empty probe IDs" % pid)

        script_abs = _resolve_confined_script(p.get("script_path"), run_dir, suite_root, "probe %s" % pid)

        nc_rel = p.get("negative_control_script")
        nc_abs = None
        nc_args = p.get("negative_control_args", [])
        if not isinstance(nc_args, list) or not all(isinstance(x, str) for x in nc_args):
            raise ValueError("Probe %s negative_control_args must be a list of strings" % pid)
        if nc_rel is not None:
            nc_abs = _resolve_confined_script(nc_rel, run_dir, suite_root, "probe %s negative_control_script" % pid)

        entry = {
            "id": pid,
            "assumption_id": p.get("assumption_id"),
            "script_path": p["script_path"],
            "script_abs": script_abs,
            "args": list(pargs),
            "io_class": io_cls,
            "timeout_sec": tsec,
            "depends_on": list(deps),
            "negative_control_script": nc_rel,
            "negative_control_abs": nc_abs,
            "negative_control_args": list(nc_args),
        }
        probes_by_id[pid] = entry
        ordered_probes.append(entry)

    # DAG validation: unknown dependencies + Kahn topological cycle check
    indeg = {p["id"]: 0 for p in ordered_probes}
    children = {p["id"]: [] for p in ordered_probes}
    for p in ordered_probes:
        for dep in p["depends_on"]:
            if dep == p["id"]:
                raise ValueError("MANIFEST_DAG_CYCLE: probe %r depends on itself" % (p["id"],))
            if dep not in probes_by_id:
                raise ValueError("MANIFEST_UNKNOWN_DEPENDENCY: probe %r depends on unknown id %r" % (p["id"], dep))
            children[dep].append(p["id"])
            indeg[p["id"]] += 1

    ready = [pid for pid, deg in indeg.items() if deg == 0]
    visited = 0
    while ready:
        cur = ready.pop()
        visited += 1
        for ch in children[cur]:
            indeg[ch] -= 1
            if indeg[ch] == 0:
                ready.append(ch)
    if visited != len(ordered_probes):
        cycle_nodes = sorted(pid for pid, deg in indeg.items() if deg > 0)
        raise ValueError("MANIFEST_DAG_CYCLE: cyclic dependency detected among probes: %s" % ", ".join(cycle_nodes))

    return {
        "max_concurrency": max_conc,
        "max_shared_cli_concurrency": max_shared,
        "default_timeout_sec": default_timeout,
        "probes": ordered_probes,
    }


def _exec_single_script(script_abs, script_args, timeout_sec, run_dir):
    """Execute one script inside a fresh tempfile.TemporaryDirectory() with DEVNULL stdin."""
    if script_abs.suffix == ".py":
        cmd = [sys.executable, "-B", str(script_abs)] + list(script_args)
    else:
        if not os.access(str(script_abs), os.X_OK):
            raise ValueError("Non-Python probe script %s is not executable" % script_abs)
        cmd = [str(script_abs)] + list(script_args)

    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="probe-scratch-") as scratch:
        env = dict(os.environ)
        env["TMPDIR"] = scratch
        env["PROBE_SCRATCH_DIR"] = scratch
        env["PROBE_RUN_DIR"] = str(run_dir)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        try:
            proc = subprocess.run(
                cmd,
                cwd=scratch,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout_sec,
            )
            stdout_b = proc.stdout or b""
            stderr_b = proc.stderr or b""
            rc = proc.returncode
            timed_out = False
        except subprocess.TimeoutExpired as exc:
            stdout_b = exc.stdout if isinstance(exc.stdout, bytes) else (exc.stdout.encode("utf-8") if isinstance(exc.stdout, str) else b"")
            stderr_b = exc.stderr if isinstance(exc.stderr, bytes) else (exc.stderr.encode("utf-8") if isinstance(exc.stderr, str) else b"")
            rc = -1
            timed_out = True
    dur_ms = int((time.monotonic() - t0) * 1000)
    return {
        "exit_code": rc,
        "timed_out": timed_out,
        "duration_ms": dur_ms,
        "stdout_sha256": _sha256_bytes(stdout_b),
        "stderr_sha256": _sha256_bytes(stderr_b),
        "output_sha256": _sha256_bytes(stdout_b + stderr_b),
        "stdout_bytes": len(stdout_b),
        "stderr_bytes": len(stderr_b),
    }


def run_manifest(
    manifest_path,
    out_path=None,
    run_dir=None,
    slots_file=None,
    max_slots=DEFAULT_HOST_SLOTS,
    load_ratio=DEFAULT_LOAD_RATIO,
    sequential=False,
):
    mp = Path(manifest_path).resolve()
    if run_dir is None:
        # Infer run_dir from <run_dir>/eval/suite/manifest.json
        if mp.parent.name == "suite" and mp.parent.parent.name == "eval":
            run_root = mp.parent.parent.parent
        else:
            run_root = mp.parent
    else:
        run_root = Path(run_dir).resolve()

    raw_bytes = cp.read_regular_bytes(mp, str(mp), confine_root=run_root)
    manifest_sha = _sha256_bytes(raw_bytes)
    manifest_obj = cp.strict_json_loads(raw_bytes.decode("utf-8"), mp.name)
    validated = validate_manifest(manifest_obj, run_root)

    ncpu = os.cpu_count() or 1
    load_1m = get_load_1m()
    load_throttled = bool(load_1m > (load_ratio * ncpu))

    if sequential or load_throttled:
        eff_conc = 1
    else:
        eff_conc = validated["max_concurrency"]

    shared_cli_cap = min(validated["max_shared_cli_concurrency"], eff_conc)
    heavy_cap = min(DEFAULT_MAX_HEAVY_BUILD, eff_conc)

    class_sems = {
        "pure_local": threading.Semaphore(eff_conc),
        "shared_cli_readonly": threading.Semaphore(max(1, shared_cli_cap)),
        "heavy_build": threading.Semaphore(max(1, heavy_cap)),
    }
    slot_pool = HostSlotPool(slots_file, max_slots=max_slots)

    def run_one(entry):
        sem = class_sems[entry["io_class"]]
        with sem:
            slot_handle = slot_pool.acquire()
            try:
                res = _exec_single_script(entry["script_abs"], entry["args"], entry["timeout_sec"], run_root)
                nc_res = None
                if entry["negative_control_abs"] is not None:
                    nc_exec = _exec_single_script(
                        entry["negative_control_abs"],
                        entry["negative_control_args"],
                        entry["timeout_sec"],
                        run_root,
                    )
                    nc_res = {
                        "script_path": entry["negative_control_script"],
                        "exit_code": nc_exec["exit_code"],
                        "timed_out": nc_exec["timed_out"],
                        "duration_ms": nc_exec["duration_ms"],
                        "stdout_sha256": nc_exec["stdout_sha256"],
                        "stderr_sha256": nc_exec["stderr_sha256"],
                        "output_sha256": nc_exec["output_sha256"],
                        "passed": (nc_exec["exit_code"] == 0 and not nc_exec["timed_out"]),
                    }
            finally:
                slot_pool.release(slot_handle)
        return {
            "id": entry["id"],
            "assumption_id": entry["assumption_id"],
            "script_path": entry["script_path"],
            "io_class": entry["io_class"],
            "exit_code": res["exit_code"],
            "timed_out": res["timed_out"],
            "duration_ms": res["duration_ms"],
            "stdout_sha256": res["stdout_sha256"],
            "stderr_sha256": res["stderr_sha256"],
            "output_sha256": res["output_sha256"],
            "stdout_bytes": res["stdout_bytes"],
            "stderr_bytes": res["stderr_bytes"],
            "negative_control": nc_res,
        }

    # DAG-respecting concurrent execution
    probes = validated["probes"]
    remaining = {p["id"]: p for p in probes}
    results_map = {}
    in_flight = {}

    with ThreadPoolExecutor(max_workers=eff_conc) as executor:
        while remaining or in_flight:
            ready_now = [
                pid for pid, p in list(remaining.items())
                if all(dep in results_map for dep in p["depends_on"])
            ]
            for pid in ready_now:
                entry = remaining.pop(pid)
                fut = executor.submit(run_one, entry)
                in_flight[fut] = pid
            if in_flight:
                done, _ = wait(in_flight.keys(), return_when=FIRST_COMPLETED)
                for fut in done:
                    pid = in_flight.pop(fut)
                    results_map[pid] = fut.result()

    ordered_results = [results_map[p["id"]] for p in probes]
    summary = {
        "total": len(ordered_results),
        "passed": sum(1 for r in ordered_results if r["exit_code"] == 0 and not r["timed_out"]),
        "failed": sum(1 for r in ordered_results if r["exit_code"] != 0 and not r["timed_out"]),
        "timed_out": sum(1 for r in ordered_results if r["timed_out"]),
        "nc_passed": sum(1 for r in ordered_results if r["negative_control"] and r["negative_control"]["passed"]),
        "nc_failed": sum(1 for r in ordered_results if r["negative_control"] and not r["negative_control"]["passed"]),
    }

    payload = {
        "schema_version": "probe-results/1",
        "manifest_sha256": manifest_sha,
        "load_1m": round(load_1m, 3),
        "ncpu": ncpu,
        "load_throttled": load_throttled,
        "effective_concurrency": eff_conc,
        "shared_cli_concurrency_cap": max(1, shared_cli_cap),
        "summary": summary,
        "results": ordered_results,
    }

    if out_path:
        op = Path(out_path)
        op.parent.mkdir(parents=True, exist_ok=True)
        tmp = op.parent / (".%s.tmp.%d" % (op.name, os.getpid()))
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(str(tmp), str(op))

    return payload


def main():
    parser = argparse.ArgumentParser(description="Execute declarative probe-manifest/1 batch probe suites.")
    parser.add_argument("--manifest", required=True, help="Path to eval/suite/manifest.json")
    parser.add_argument("--out", default=None, help="Output path for RESULTS_R<r>.json")
    parser.add_argument("--run-dir", default=None, help="Run directory root (defaults to parent of eval/suite/)")
    parser.add_argument("--slots-file", default=None, help="Optional host-global flock slots pool path")
    parser.add_argument("--max-slots", type=int, default=DEFAULT_HOST_SLOTS, help="Host-global slot pool size")
    parser.add_argument("--load-ratio", type=float, default=DEFAULT_LOAD_RATIO, help="Throttle to concurrency=1 when load_1m > ratio * ncpu")
    parser.add_argument("--sequential", action="store_true", help="Force sequential execution (concurrency=1)")

    args = parser.parse_args()
    try:
        payload = run_manifest(
            args.manifest,
            out_path=args.out,
            run_dir=args.run_dir,
            slots_file=args.slots_file,
            max_slots=args.max_slots,
            load_ratio=args.load_ratio,
            sequential=args.sequential,
        )
    except (ValueError, OSError, UnicodeDecodeError, RecursionError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2, sort_keys=True), file=sys.stderr)
        return 1
    print(json.dumps({"ok": True, "summary": payload["summary"], "load_throttled": payload["load_throttled"], "effective_concurrency": payload["effective_concurrency"]}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
