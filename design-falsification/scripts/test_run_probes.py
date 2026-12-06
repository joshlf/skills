"""Stdlib unittest suite for run_probes.py (probe-manifest/1 and QG-3a parity, Python 3.8+)."""

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_probes as rp  # noqa: E402


def write_script(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")


class RunProbesTests(unittest.TestCase):
    def test_qg3a_parallel_vs_sequential_parity_scratch_isolation_and_dag_order(self):
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            suite = rd / "eval" / "suite"
            suite.mkdir(parents=True)

            # 5 probes (4 passing = 80% live-path rc==0, 1 intentional fail) + paired NCs;
            # every probe writes to ./shared.tmp in cwd to prove zero scratch collision!
            for i in range(1, 5):
                write_script(
                    suite / f"p{i}.py",
                    f"from pathlib import Path\n"
                    f"Path('shared.tmp').write_text('probe-{i}', encoding='utf-8')\n"
                    f"assert Path('shared.tmp').read_text(encoding='utf-8') == 'probe-{i}'\n"
                    f"print('PASS-{i}')\n",
                )
                write_script(suite / f"nc{i}.py", f"print('NC-OK-{i}')\n")
            write_script(suite / "p5.py", "import sys; print('FAIL-5'); sys.exit(2)\n")
            write_script(suite / "nc5.py", "print('NC-OK-5')\n")

            manifest = {
                "schema_version": "probe-manifest/1",
                "round": 1,
                "max_concurrency": 6,
                "max_shared_cli_concurrency": 3,
                "default_timeout_sec": 30,
                "probes": [
                    {"id": "P1", "assumption_id": "A1", "script_path": "eval/suite/p1.py", "io_class": "pure_local", "negative_control_script": "eval/suite/nc1.py"},
                    {"id": "P2", "assumption_id": "A2", "script_path": "eval/suite/p2.py", "io_class": "shared_cli_readonly", "negative_control_script": "eval/suite/nc2.py"},
                    {"id": "P3", "assumption_id": "A3", "script_path": "eval/suite/p3.py", "io_class": "shared_cli_readonly", "depends_on": ["P1"], "negative_control_script": "eval/suite/nc3.py"},
                    {"id": "P4", "assumption_id": "A4", "script_path": "eval/suite/p4.py", "io_class": "heavy_build", "negative_control_script": "eval/suite/nc4.py"},
                    {"id": "P5", "assumption_id": "A5", "script_path": "eval/suite/p5.py", "io_class": "pure_local", "negative_control_script": "eval/suite/nc5.py"},
                ],
            }
            mpath = suite / "manifest.json"
            mpath.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

            slots = rd / "eval_light.slots"
            with mock.patch.object(rp, "get_load_1m", return_value=0.1):
                par = rp.run_manifest(str(mpath), out_path=str(suite / "RESULTS_PAR.json"), slots_file=str(slots), sequential=False)
                seq = rp.run_manifest(str(mpath), out_path=str(suite / "RESULTS_SEQ.json"), slots_file=str(slots), sequential=True)

            self.assertEqual(par["summary"], {"total": 5, "passed": 4, "failed": 1, "timed_out": 0, "nc_passed": 5, "nc_failed": 0})
            self.assertEqual(par["summary"], seq["summary"])
            self.assertEqual(len(par["results"]), len(seq["results"]))
            for r_par, r_seq in zip(par["results"], seq["results"]):
                self.assertEqual(r_par["id"], r_seq["id"])
                self.assertEqual(r_par["exit_code"], r_seq["exit_code"])
                self.assertEqual(r_par["output_sha256"], r_seq["output_sha256"])
                self.assertEqual(r_par["negative_control"]["output_sha256"], r_seq["negative_control"]["output_sha256"])
                self.assertTrue(r_par["negative_control"]["passed"])

    def test_fail_closed_cycles_traversal_and_escaping_symlinks(self):
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            suite = rd / "eval" / "suite"
            suite.mkdir(parents=True)
            write_script(suite / "a.py", "print('a')\n")
            write_script(suite / "b.py", "print('b')\n")

            # Cycle A -> B -> A fails closed
            cyc = {
                "schema_version": "probe-manifest/1",
                "probes": [
                    {"id": "A", "script_path": "eval/suite/a.py", "depends_on": ["B"]},
                    {"id": "B", "script_path": "eval/suite/b.py", "depends_on": ["A"]},
                ],
            }
            with self.assertRaises(ValueError) as ctx_c:
                rp.validate_manifest(cyc, rd)
            self.assertIn("MANIFEST_DAG_CYCLE", str(ctx_c.exception))

            # '..' traversal fails closed
            trav = {
                "schema_version": "probe-manifest/1",
                "probes": [{"id": "A", "script_path": "eval/suite/../../etc/passwd"}],
            }
            with self.assertRaises(ValueError) as ctx_t:
                rp.validate_manifest(trav, rd)
            self.assertIn("traversal", str(ctx_t.exception))

            # Escaping symlink fails closed
            outside = rd / "outside.py"
            outside.write_text("print('escape')\n", encoding="utf-8")
            esc_link = suite / "escape.py"
            os.symlink(str(outside), str(esc_link))
            sym = {
                "schema_version": "probe-manifest/1",
                "probes": [{"id": "A", "script_path": "eval/suite/escape.py"}],
            }
            with self.assertRaises(ValueError) as ctx_s:
                rp.validate_manifest(sym, rd)
            self.assertIn("escapes eval/suite/", str(ctx_s.exception))

    def test_host_load_throttle_shared_cli_cap_and_timeout(self):
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            suite = rd / "eval" / "suite"
            suite.mkdir(parents=True)
            write_script(suite / "ok.py", "print('ok')\n")
            write_script(suite / "slow.py", "import time; time.sleep(5)\n")

            # High load -> throttled to concurrency 1
            m1 = suite / "m1.json"
            m1.write_text(json.dumps({
                "schema_version": "probe-manifest/1",
                "max_concurrency": 6,
                "max_shared_cli_concurrency": 3,
                "probes": [{"id": "P1", "script_path": "eval/suite/ok.py", "io_class": "shared_cli_readonly"}],
            }), encoding="utf-8")
            ncpu = os.cpu_count() or 1
            with mock.patch.object(rp, "get_load_1m", return_value=ncpu * 1.5):
                out = rp.run_manifest(str(m1))
            self.assertTrue(out["load_throttled"])
            self.assertEqual(out["effective_concurrency"], 1)
            self.assertEqual(out["shared_cli_concurrency_cap"], 1)

            # Timeout enforced cleanly
            m2 = suite / "m2.json"
            m2.write_text(json.dumps({
                "schema_version": "probe-manifest/1",
                "probes": [{"id": "SLOW", "script_path": "eval/suite/slow.py", "timeout_sec": 1}],
            }), encoding="utf-8")
            with mock.patch.object(rp, "get_load_1m", return_value=0.1):
                out2 = rp.run_manifest(str(m2))
            self.assertTrue(out2["results"][0]["timed_out"])
            self.assertEqual(out2["summary"]["timed_out"], 1)

    def test_qg3a_second_suite_and_shared_cli_readonly_concurrency_cap(self):
        # Second independent live-path suite (>= 80% passing) verifying shared_cli_readonly <= 3 live cap
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            suite = rd / "eval" / "suite"
            suite.mkdir(parents=True)
            meter_dir = rd / "meter"
            meter_dir.mkdir()
            write_script(
                suite / "cli_probe.py",
                "import os, sys, time\n"
                "from pathlib import Path\n"
                "mdir = Path(sys.argv[1])\n"
                "pid = sys.argv[2]\n"
                "marker = mdir / (pid + '.active')\n"
                "marker.write_text('1', encoding='utf-8')\n"
                "try:\n"
                "    active = len(list(mdir.glob('*.active')))\n"
                "    (mdir / (pid + '.seen')).write_text(str(active), encoding='utf-8')\n"
                "    time.sleep(0.08)\n"
                "finally:\n"
                "    marker.unlink(missing_ok=True)\n"
                "print('CLI-OK-' + pid)\n",
            )
            probes = [
                {
                    "id": f"C{i}",
                    "assumption_id": f"A{i}",
                    "script_path": "eval/suite/cli_probe.py",
                    "args": [str(meter_dir), f"C{i}"],
                    "io_class": "shared_cli_readonly",
                }
                for i in range(1, 7)
            ]
            mpath = suite / "manifest.json"
            mpath.write_text(json.dumps({
                "schema_version": "probe-manifest/1",
                "max_concurrency": 6,
                "max_shared_cli_concurrency": 3,
                "probes": probes,
            }), encoding="utf-8")

            with mock.patch.object(rp, "get_load_1m", return_value=0.1):
                par = rp.run_manifest(str(mpath), sequential=False)
                max_seen = max(int(p.read_text(encoding="utf-8")) for p in meter_dir.glob("*.seen"))
                seq = rp.run_manifest(str(mpath), sequential=True)

            self.assertLessEqual(max_seen, 3, f"shared_cli_readonly exceeded cap 3 (saw {max_seen})")
            self.assertEqual(par["summary"]["passed"], 6)
            for r_par, r_seq in zip(par["results"], seq["results"]):
                self.assertEqual(r_par["exit_code"], r_seq["exit_code"])
                self.assertEqual(r_par["output_sha256"], r_seq["output_sha256"])


if __name__ == "__main__":
    unittest.main()
