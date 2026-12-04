#!/usr/bin/env python3
"""Tests for django_scanner.py — run with:
    python3 -m unittest discover -s tests -v
from the django-scanner staging directory.
"""

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import django_scanner as ds

ADMIN_LOGIN_PAGE = """<!DOCTYPE html>
<html><head><title>Log in | Django site admin</title></head>
<body><h1>Django administration</h1>
<form method="post"><input type="hidden" name="csrfmiddlewaretoken"
value="abc123"><input name="username"></form></body></html>"""


class MockHandler(BaseHTTPRequestHandler):
    mode = "admin"

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/admin/login/":
            if MockHandler.mode == "admin":
                body = ADMIN_LOGIN_PAGE.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
        elif self.path == "/":
            body = b"<html><head><title>home</title></head><body>hi</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()


def start_mock_server(mode):
    MockHandler.mode = mode
    server = ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, "http://127.0.0.1:%d" % server.server_address[1]


class TestParseVersion(unittest.TestCase):
    def test_plain_release(self):
        key, display, bare = ds.parse_version("5.2.19")
        self.assertEqual(key, (5, 2, 19, 4, 0))
        self.assertEqual(display, "5.2.19")
        self.assertFalse(bare)

    def test_fixed_release(self):
        key, display, bare = ds.parse_version("6.1.4")
        self.assertEqual(key, (6, 1, 4, 4, 0))
        self.assertEqual(display, "6.1.4")

    def test_leading_v(self):
        _key, display, _bare = ds.parse_version("v6.0.11")
        self.assertEqual(display, "6.0.11")

    def test_bare_minor(self):
        key, _display, bare = ds.parse_version("5.2")
        self.assertIsNone(key)
        self.assertTrue(bare)

    def test_bare_major_minor(self):
        _key, _display, bare = ds.parse_version("6.1")
        self.assertTrue(bare)

    def test_alpha(self):
        key, display, bare = ds.parse_version("6.1a1")
        self.assertEqual(key, (6, 1, 0, 1, 1))
        self.assertEqual(display, "6.1a1")
        self.assertFalse(bare)

    def test_rc(self):
        key, display, _bare = ds.parse_version("6.1rc1")
        self.assertEqual(key, (6, 1, 0, 3, 1))
        self.assertEqual(display, "6.1rc1")

    def test_release_candidate_of_fix(self):
        key, _display, _bare = ds.parse_version("6.1.4rc1")
        self.assertEqual(key, (6, 1, 4, 3, 1))

    def test_next_series_alpha(self):
        key, display, _bare = ds.parse_version("6.2a1")
        self.assertEqual(key, (6, 2, 0, 1, 1))
        self.assertEqual(display, "6.2a1")

    def test_latest(self):
        key, _display, bare = ds.parse_version("latest")
        self.assertIsNone(key)
        self.assertFalse(bare)

    def test_garbage(self):
        key, _display, _bare = ds.parse_version("not a version")
        self.assertIsNone(key)

    def test_ordering(self):
        self.assertLess(ds._version_key("6.1a1"), ds._version_key("6.1.0"))
        self.assertLess(ds._version_key("6.1.0"), ds._version_key("6.1.4rc1"))
        self.assertLess(ds._version_key("6.1.4rc1"), ds._version_key("6.1.4"))
        self.assertLess(ds._version_key("6.1.4"), ds._version_key("6.2a1"))
        self.assertLess(ds._version_key("5.2.19"), ds._version_key("5.2.20"))


class TestGrading(unittest.TestCase):
    def _grade(self, raw, exposure=None):
        key, _display, _bare = ds.parse_version(raw)
        return ds.grade_all(key, exposure)

    def test_5_2_19_vulnerable_all(self):
        overall, per = self._grade("5.2.19")
        self.assertEqual(overall, "VULNERABLE")
        self.assertTrue(all(c["verdict"] == "VULNERABLE" for c in per))
        self.assertEqual(len(per), 7)

    def test_5_2_20_patched_all(self):
        overall, per = self._grade("5.2.20")
        self.assertEqual(overall, "PATCHED")
        self.assertTrue(all(c["verdict"] == "PATCHED" for c in per))

    def test_6_0_bands(self):
        overall, _per = self._grade("6.0.10")
        self.assertEqual(overall, "VULNERABLE")
        overall, _per = self._grade("6.0.11")
        self.assertEqual(overall, "PATCHED")

    def test_6_1_bands(self):
        overall, _per = self._grade("6.1.3")
        self.assertEqual(overall, "VULNERABLE")
        overall, _per = self._grade("6.1.4")
        self.assertEqual(overall, "PATCHED")

    def test_august_patch_trap(self):
        # 5.2.17 / 6.0.8 fixed the August CVE-2026-15307, not the
        # December flaws: still vulnerable to all seven.
        for raw in ("5.2.17", "6.0.8", "5.2.18", "6.0.9"):
            overall, _per = self._grade(raw)
            self.assertEqual(overall, "VULNERABLE", raw)

    def test_one_patch_behind_trap(self):
        for raw in ("5.2.19", "6.0.10", "6.1.3"):
            overall, _per = self._grade(raw)
            self.assertEqual(overall, "VULNERABLE", raw)

    def test_eol_unknown(self):
        for raw in ("5.1.15", "5.0.14", "4.2.23", "3.2.25"):
            overall, per = self._grade(raw)
            self.assertEqual(overall, "UNKNOWN", raw)
            self.assertTrue(all(c["verdict"] == "UNKNOWN" for c in per))

    def test_next_series_patched(self):
        overall, per = self._grade("6.2a1")
        self.assertEqual(overall, "PATCHED")
        self.assertTrue(all(c["verdict"] == "PATCHED" for c in per))

    def test_prerelease_vulnerable(self):
        overall, _per = self._grade("6.1a1")
        self.assertEqual(overall, "VULNERABLE")
        overall, _per = self._grade("6.1.4rc1")
        self.assertEqual(overall, "VULNERABLE")

    def test_bare_unknown(self):
        key, _display, bare = ds.parse_version("5.2")
        self.assertTrue(bare)
        overall, per = ds.grade_all(key)
        self.assertEqual(overall, "UNKNOWN")
        self.assertTrue(all(c["verdict"] == "UNKNOWN" for c in per))

    def test_no_version_unknown(self):
        overall, per = ds.grade_all(None)
        self.assertEqual(overall, "UNKNOWN")


class TestExposure(unittest.TestCase):
    def _exposure_all_true(self):
        return {"raster": True, "range_in": True, "truncatechars": True,
                "cache": True, "admin": True, "admin_onetoone": True,
                "gis": True}

    def _exposure_all_false(self):
        return {k: False for k in self._exposure_all_true()}

    def test_all_signals_present_stays_vulnerable(self):
        key, _d, _b = ds.parse_version("5.2.19")
        overall, per = ds.grade_all(key, self._exposure_all_true())
        self.assertEqual(overall, "VULNERABLE")
        self.assertTrue(all(c["verdict"] == "VULNERABLE" for c in per))

    def test_no_signals_all_not_exposed(self):
        key, _d, _b = ds.parse_version("5.2.19")
        overall, per = ds.grade_all(key, self._exposure_all_false())
        self.assertEqual(overall, "NOT-EXPOSED")
        self.assertTrue(all(c["verdict"] == "NOT-EXPOSED" for c in per))

    def test_no_signals_patched_version_stays_patched(self):
        key, _d, _b = ds.parse_version("5.2.20")
        overall, per = ds.grade_all(key, self._exposure_all_false())
        self.assertEqual(overall, "PATCHED")

    def test_admin_without_onetoone(self):
        exposure = self._exposure_all_false()
        exposure["admin"] = True
        key, _d, _b = ds.parse_version("6.1.3")
        _overall, per = ds.grade_all(key, exposure)
        by_cve = {c["cve"]: c["verdict"] for c in per}
        self.assertEqual(by_cve["CVE-2026-119642"], "NOT-EXPOSED")
        self.assertEqual(by_cve["CVE-2026-127929"], "VULNERABLE")
        self.assertEqual(by_cve["CVE-2026-132092"], "NOT-EXPOSED")

    def test_no_gis_override(self):
        exposure = self._exposure_all_true()
        exposure["gis"] = False
        exposure["raster"] = False
        key, _d, _b = ds.parse_version("5.2.19")
        _overall, per = ds.grade_all(key, exposure)
        by_cve = {c["cve"]: c["verdict"] for c in per}
        self.assertEqual(by_cve["CVE-2026-124827"], "NOT-EXPOSED")
        self.assertEqual(by_cve["CVE-2026-132809"], "NOT-EXPOSED")
        self.assertEqual(by_cve["CVE-2026-132092"], "VULNERABLE")

    def test_no_admin_override(self):
        exposure = self._exposure_all_true()
        exposure["admin"] = False
        exposure["admin_onetoone"] = False
        key, _d, _b = ds.parse_version("5.2.19")
        _overall, per = ds.grade_all(key, exposure)
        by_cve = {c["cve"]: c["verdict"] for c in per}
        self.assertEqual(by_cve["CVE-2026-119642"], "NOT-EXPOSED")
        self.assertEqual(by_cve["CVE-2026-127929"], "NOT-EXPOSED")
        self.assertEqual(by_cve["CVE-2026-124827"], "VULNERABLE")

    def test_no_cache_override(self):
        exposure = self._exposure_all_true()
        exposure["cache"] = False
        key, _d, _b = ds.parse_version("5.2.19")
        _overall, per = ds.grade_all(key, exposure)
        by_cve = {c["cve"]: c["verdict"] for c in per}
        self.assertEqual(by_cve["CVE-2026-125673"], "NOT-EXPOSED")
        self.assertEqual(by_cve["CVE-2026-115868"], "VULNERABLE")


def write_project(tmpdir, files):
    root = Path(tmpdir)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    return str(root)


class TestProjectScan(unittest.TestCase):
    def test_full_exposure_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = write_project(tmp, {
                "requirements.txt": "Django==5.2.19\n",
                "myapp/models.py": (
                    "from django.contrib.gis.db import models\n"
                    "class Site(models.Model):\n"
                    "    raster = models.RasterField()\n"
                    "    parent = models.OneToOneField('self', "
                    "primary_key=True, on_delete=models.CASCADE)\n"),
                "myapp/admin.py": (
                    "from django.contrib import admin\n"
                    "from .models import Site\n"
                    "admin.site.register(Site)\n"),
                "myapp/views.py": (
                    "from django.views.decorators.cache import cache_page\n"
                    "from django.utils.text import Truncator\n"
                    "@cache_page(60)\n"
                    "def index(request):\n"
                    "    return list(Site.objects.filter("
                    "name__range=(1, 2, 3)))\n"),
                "config/settings.py": (
                    "INSTALLED_APPS = ['django.contrib.admin', "
                    "'django.contrib.gis']\n"
                    "MIDDLEWARE = ['django.middleware.cache."
                    "UpdateCacheMiddleware']\n"),
            })
            exposure, files, _notes = ds.scan_project(project)
            self.assertTrue(exposure["raster"])
            self.assertTrue(exposure["range_in"])
            self.assertTrue(exposure["truncatechars"])
            self.assertTrue(exposure["cache"])
            self.assertTrue(exposure["admin"])
            self.assertTrue(exposure["admin_onetoone"])
            self.assertTrue(exposure["gis"])
            self.assertGreater(files, 0)
            result = ds.check_project_dir(project)
            self.assertEqual(result["version"], "5.2.19")
            self.assertEqual(result["verdict"], "VULNERABLE")

    def test_clean_project_not_exposed(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = write_project(tmp, {
                "requirements.txt": "Django==5.2.19\n",
                "myapp/models.py": (
                    "from django.db import models\n"
                    "class Post(models.Model):\n"
                    "    title = models.CharField(max_length=200)\n"),
                "myapp/views.py": "def index(request): return None\n",
            })
            exposure, _files, _notes = ds.scan_project(project)
            self.assertFalse(any(exposure.values()))
            result = ds.check_project_dir(project)
            self.assertEqual(result["version"], "5.2.19")
            self.assertEqual(result["verdict"], "NOT-EXPOSED")

    def test_patched_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = write_project(tmp, {
                "requirements.txt": "Django==6.1.4\n",
                "myapp/models.py": "from django.db import models\n",
            })
            result = ds.check_project_dir(project)
            self.assertEqual(result["version"], "6.1.4")
            self.assertEqual(result["verdict"], "PATCHED")

    def test_range_requirement_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = write_project(tmp, {
                "requirements.txt": "Django>=5.2,<6.0\n",
            })
            result = ds.check_project_dir(project)
            self.assertIsNone(result["version"])
            self.assertEqual(result["verdict"], "UNKNOWN")
            self.assertIn("range", result["detail"])

    def test_pipfile_lock_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = write_project(tmp, {
                "Pipfile.lock": json.dumps({
                    "default": {"django": {"version": "==6.0.10"}}}),
                # code with an exposure signal, so the grade is driven
                # by the version, not by an empty-tree scan
                "myapp/views.py": "qs = Post.objects.filter(x__in=[1])\n",
            })
            result = ds.check_project_dir(project)
            self.assertEqual(result["version"], "6.0.10")
            self.assertEqual(result["verdict"], "VULNERABLE")

    def test_pyproject_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = write_project(tmp, {
                "pyproject.toml": (
                    '[project]\ndependencies = ["Django==6.1.3"]\n'),
                "myapp/views.py": "qs = Post.objects.filter(x__in=[1])\n",
            })
            result = ds.check_project_dir(project)
            self.assertEqual(result["version"], "6.1.3")
            self.assertEqual(result["verdict"], "VULNERABLE")

    def test_vendored_django_init(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = write_project(tmp, {
                "django/__init__.py": (
                    'VERSION = (5, 2, 19, "final", 0)\n'),
                "myapp/views.py": "qs = Post.objects.filter(x__in=[1])\n",
            })
            result = ds.check_project_dir(project)
            self.assertEqual(result["version"], "5.2.19")
            self.assertEqual(result["verdict"], "VULNERABLE")

    def test_no_version_no_grade(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = write_project(tmp, {
                "myapp/models.py": "from django.db import models\n",
            })
            result = ds.check_project_dir(project)
            self.assertIsNone(result["version"])
            self.assertEqual(result["verdict"], "UNKNOWN")


class TestLocalDetection(unittest.TestCase):
    def _fake_run(self, outputs):
        def fake(cmd):
            key = tuple(cmd)
            if key in outputs:
                return outputs[key]
            return None, ""
        return fake

    def test_pip_show(self):
        outputs = {
            ("pip", "show", "django"): (
                0, "Name: Django\nVersion: 5.2.19\nLocation: /x\n"),
        }
        with mock.patch.object(ds, "_run", self._fake_run(outputs)):
            result = ds.check_local()
        self.assertEqual(result["version"], "5.2.19")
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertIn("pip show django", result["version_source"])

    def test_import_fallback(self):
        outputs = {
            ("pip", "show", "django"): (1, ""),
            ("pip3", "show", "django"): (1, ""),
            ("python3", "-c",
             "import django; print(django.__version__)"): (
                 0, "6.0.10\n"),
        }
        with mock.patch.object(ds, "_run", self._fake_run(outputs)):
            result = ds.check_local()
        self.assertEqual(result["version"], "6.0.10")
        self.assertEqual(result["verdict"], "VULNERABLE")

    def test_no_django_found(self):
        with mock.patch.object(ds, "_run", lambda cmd: (None, "")):
            result = ds.check_local()
        self.assertIsNone(result["version"])
        self.assertEqual(result["verdict"], "UNKNOWN")


class TestUrlProbe(unittest.TestCase):
    def test_admin_exposed(self):
        server, base = start_mock_server("admin")
        try:
            result = ds.probe_url(base)
        finally:
            server.shutdown()
        self.assertTrue(result["admin_exposed"])
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertTrue(any("Django administration" in m
                            for m in result["markers"]))
        self.assertIn("119642", result["detail"])

    def test_admin_404(self):
        server, base = start_mock_server("none")
        try:
            result = ds.probe_url(base)
        finally:
            server.shutdown()
        self.assertFalse(result["admin_exposed"])
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertIn("404", result["detail"])

    def test_unreachable(self):
        result = ds.probe_url("http://127.0.0.1:1")
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertIn("could not reach", result["detail"])


class TestInventoryAndCli(unittest.TestCase):
    def test_inventory_mixed(self):
        entries = [
            {"name": "prod", "version": "5.2.19"},
            {"name": "staging", "version": "6.1.4"},
            {"name": "broken"},
        ]
        results = ds.run_inventory(entries)
        self.assertEqual(len(results), 3)
        self.assertEqual(results[0]["verdict"], "VULNERABLE")
        self.assertEqual(results[1]["verdict"], "PATCHED")
        self.assertEqual(results[2]["verdict"], "UNKNOWN")
        self.assertEqual(ds.worst_verdict(results), "VULNERABLE")

    def test_list_contains_all_cves(self):
        self.assertIn("CVE-2026-132092", ds.ADVISORY_TABLE)
        self.assertIn("CVE-2026-124827", ds.ADVISORY_TABLE)
        self.assertIn("CVE-2026-115868", ds.ADVISORY_TABLE)
        self.assertIn("CVE-2026-125673", ds.ADVISORY_TABLE)
        self.assertIn("CVE-2026-119642", ds.ADVISORY_TABLE)
        self.assertIn("CVE-2026-127929", ds.ADVISORY_TABLE)
        self.assertIn("CVE-2026-132809", ds.ADVISORY_TABLE)

    def _run_cli(self, *args):
        proc = subprocess.run(
            [sys.executable, str(Path(ds.__file__)), *args],
            capture_output=True, text=True, timeout=30)
        return proc

    def test_cli_version_vulnerable_exit_1(self):
        proc = self._run_cli("--version", "5.2.19")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("VULNERABLE", proc.stdout)
        self.assertIn("CVE-2026-132092", proc.stdout)

    def test_cli_version_patched_exit_0(self):
        proc = self._run_cli("--version", "6.1.4")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("PATCHED", proc.stdout)

    def test_cli_version_eol_exit_2(self):
        proc = self._run_cli("--version", "4.2.23")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("UNKNOWN", proc.stdout)

    def test_cli_no_args_exit_3(self):
        proc = self._run_cli()
        self.assertEqual(proc.returncode, 3)

    def test_cli_json(self):
        proc = self._run_cli("--version", "6.0.10", "--json")
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(len(data["cves"]), 7)
        self.assertEqual(data["results"][0]["verdict"], "VULNERABLE")

    def test_cli_no_gis_flag(self):
        proc = self._run_cli("--version", "5.2.19", "--no-gis")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("NOT-EXPOSED", proc.stdout)

    def test_cli_list(self):
        proc = self._run_cli("--list")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("CVE-2026-124827", proc.stdout)
        self.assertIn("5.2.20", proc.stdout)

    def test_cli_version_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt",
                                         delete=False) as handle:
            handle.write("prod 5.2.19\nstaging 6.1.4\n# comment\n")
            path = handle.name
        try:
            proc = self._run_cli("--version-file", path)
        finally:
            os.unlink(path)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("prod", proc.stdout)
        self.assertIn("staging", proc.stdout)


if __name__ == "__main__":
    unittest.main()
