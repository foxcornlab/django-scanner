#!/usr/bin/env python3
"""Detection-only triage for the Django security releases of 2 Dec 2026.

Django shipped 6.1.4, 6.0.11 and 5.2.20 on 2 December 2026, fixing
seven flaws at once. The headline is CVE-2026-132092, a SQL injection
in the `range` and `in` lookups, rated CVSS 3.1 9.8 Critical (CVSS
4.0 9.3): queries involving aliases or key transforms containing
percent signs are injectable, and the `__range` flaw needs more than
two right-hand-side values while the `__in` flaw needs a bilateral
transform. The named flaw is Django4Shell, CVE-2026-124827, CVSS 3.1
8.8 High (CVSS 4.0 8.7): assigning a raster data definition to
`django.contrib.gis.db.models.RasterField` with a user-controlled
`name` and a non-default `driver` makes GDAL write a file to an
attacker-controlled location, which depending on the raster driver
can lead to remote code execution. `RasterField` falls back to the
`CharField` form field, so the flaw was reachable by default on
models with `RasterField` registered in the admin or using
`ModelForm`s or writable model serializers. The same releases fix
CVE-2026-115868 (XSS in `truncatechars_html`, 3.1 6.1), CVE-2026-
125673 (cache poisoning via dot segments in request paths, 3.1 3.7
/ 4.0 6.3), CVE-2026-119642 and CVE-2026-127929 (information leakage
in the admin changelist via a `pk` alias for `OneToOneField` and via
reverse relations, both 3.1 2.7 / 4.0 5.1) and CVE-2026-132809 (heap
buffer overflow in `OGRGeometry.wkb` for geometries over 4GB, 3.1
5.3 / 4.0 6.9).

Detection only. This scanner never sends a payload, never submits a
form, never runs a query and never sends a crafted request of any
kind. It grades a version string against the fix table, reads the
version of the Django installed on this host (`pip show django`,
then importing Django, then `python -m django --version`), reads a
pinned version out of a project's requirements or lockfile, and
scans a project directory for the exposure signals each flaw needs:
`RasterField` in models for Django4Shell, `__range` / `__in` use
for the SQL injection, `truncatechars_html` for the XSS, cache
middleware or `cache_page` for the cache poisoning, the admin with
registered models for the changelist leaks, and `django.contrib.gis`
for the GDAL flaws. A plain GET of `/admin/login/` is the only
network probe, and it only reads whether the admin login page is
exposed. Django does not disclose its version to unauthenticated
visitors, so a remote probe grades UNKNOWN and says to grade
locally.

No public version-grading scanner was indexed for any of these
seven CVEs when this tool was written, and no Nuclei template
existed for either headline CVE. That is the gap this scanner
fills.
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

# ---------------------------------------------------------------------------
# The advisory table: seven CVEs, all published 2 Dec 2026, all fixed by
# the same three releases. Scores and ranges are from the CVE records
# (Django Software Foundation is the CNA); Django's own severity words
# are in the table too, because they disagree with the CVSS numbers on
# two of the seven.
# ---------------------------------------------------------------------------

# (cve, cvss31, cvss40, cwe, django_severity, short description,
#  exposure key)
ADVISORIES = [
    ("CVE-2026-132092", "9.8", "9.3", "CWE-89", "high",
     "SQL injection in `range` and `in` lookups: queries involving "
     "aliases or key transforms containing percent signs are "
     "injectable (`__range` needs more than two right-hand-side "
     "values, `__in` needs a bilateral transform)",
     "range_in"),
    ("CVE-2026-124827", "8.8", "8.7", "CWE-73", "high",
     "Django4Shell: server-side file write via `RasterField` "
     "assignment, a user-controlled `name` and a non-default "
     "`driver` make GDAL write where the attacker chooses; "
     "depending on the driver, remote code execution",
     "raster"),
    ("CVE-2026-115868", "6.1", "5.1", "CWE-79", "moderate",
     "XSS in `truncatechars_html` and `Truncator.chars(html=True)` "
     "when an input's text length matches the truncation length "
     "and the result is rendered in an HTML attribute",
     "truncatechars"),
    ("CVE-2026-125673", "3.7", "6.3", "CWE-41", "low",
     "cache poisoning via dot segments in request paths: "
     "`build_absolute_uri()` normalises `.` / `..` segments, so "
     "cached responses can be served for unintended URLs",
     "cache"),
    ("CVE-2026-119642", "2.7", "5.1", "CWE-200", "low",
     "information leakage in the admin changelist via the `pk` "
     "alias for a `OneToOneField` primary key: staff with view "
     "permission can enumerate related model data",
     "admin_onetoone"),
    ("CVE-2026-127929", "2.7", "5.1", "CWE-200", "low",
     "information leakage in the admin changelist via reverse "
     "relations: staff with view permission can enumerate model "
     "values with crafted query strings naming reverse relations",
     "admin"),
    ("CVE-2026-132809", "5.3", "6.9", "CWE-131", "low",
     "heap buffer overflow in `OGRGeometry.wkb`: an undersized "
     "buffer for geometries larger than 4GB on 64-bit platforms, "
     "service degradation when GDAL writes to it",
     "gis"),
]

CVE_BY_ID = {entry[0]: entry for entry in ADVISORIES}

# One fix table for all seven: (major, minor) -> fixed patch release.
FIX_TABLE = {
    (5, 2): "5.2.20",
    (6, 0): "6.0.11",
    (6, 1): "6.1.4",
}
# The August 2026 fix for CVE-2026-15307 (5.2.17 / 6.0.8) did NOT fix
# either December flaw: the August patch closed the spatial-lookup
# path and left the RasterField assignment path open, and the SQL
# injection is unrelated. Any version below the December fix is
# vulnerable, August patch or not.
CURRENT_STABLE = "6.1.4"  # newest release in the batch, 2 Dec 2026

USER_AGENT = "django-scanner/1.0 (detection-only; CVE-2026-132092 et al.)"

# A Django version: 5.2.20, 6.1.4, 6.1a1, 6.1rc1, 6.2a1, with an
# optional leading "v". Two-part versions ("5.2", "6.1") are bare:
# they carry no patch number and cannot be graded, unless they also
# carry a prerelease tag ("6.1a1" is pinned below 6.1.0 and grades).
VERSION_RE = re.compile(
    r"v?(\d+)\.(\d+)(?:\.(\d+))?"
    r"(?:(a|alpha|b|beta|rc)(\d+))?(?:\.?dev(\d+))?")

# prerelease rank: dev < alpha < beta < rc < final release
_PRE_RANK = {"dev": 0, "a": 1, "alpha": 1, "b": 2, "beta": 2,
             "rc": 3, None: 4}


def parse_version(raw):
    """Parse a Django version string.

    Returns (key, display, bare) where key is a tuple that sorts in
    version order — (major, minor, patch, pre_rank, pre_num) — display
    is the normalized "5.2.20" / "6.1a1" form, and bare is True when
    the string carried no patch number and no prerelease tag. A
    release sorts above any prerelease of the same core, and "6.1a1"
    sorts below "6.1.0". Returns (None, None, False) when the string
    carries no version at all ("latest", garbage).
    """
    if raw is None:
        return None, None, False
    text = str(raw).strip()
    match = VERSION_RE.search(text)
    if not match:
        return None, None, False
    major, minor = int(match.group(1)), int(match.group(2))
    patch = match.group(3)
    pre_tag, pre_num = match.group(4), match.group(5)
    dev_num = match.group(6)
    if patch is None and pre_tag is None and dev_num is None:
        return None, None, True
    patch_int = int(patch) if patch is not None else 0
    if dev_num is not None:
        rank, num = 0, int(dev_num)
    elif pre_tag is not None:
        rank, num = _PRE_RANK[pre_tag], int(pre_num)
    else:
        rank, num = 4, 0
    key = (major, minor, patch_int, rank, num)
    display = "%d.%d" % (major, minor)
    if patch is not None:
        display += ".%d" % patch_int
    if dev_num is not None:
        display += ".dev%s" % dev_num
    elif pre_tag is not None:
        display += "%s%s" % ({"a": "a", "alpha": "a", "b": "b",
                              "beta": "b", "rc": "rc"}[pre_tag], pre_num)
    return key, display, False


def _version_key(raw):
    key, _display, _bare = parse_version(raw)
    return key


FIX_KEYS = {branch: _version_key(fixed)
            for branch, fixed in FIX_TABLE.items()}


def fmt_key(key):
    if key is None:
        return "unknown"
    major, minor, patch, rank, num = key
    suffix = {0: ".dev%d" % num, 1: "a%d" % num, 2: "b%d" % num,
              3: "rc%d" % num, 4: ""}.get(rank, "")
    return "%d.%d.%d%s" % (major, minor, patch, suffix)


def grade_version(version_key):
    """Grade one version against the shared fix table.

    Returns (verdict, detail). 5.2 / 6.0 / 6.1 grade against their
    December fix; anything below 5.2 is end of life with no fix on
    the line (Django did not evaluate 5.1, 5.0 or 4.2 and says they
    may also be affected), so it grades UNKNOWN rather than clean;
    6.2 and up carry the fix in main and grade PATCHED.
    """
    if version_key is None:
        return "UNKNOWN", "no version to grade"
    major, minor = version_key[0], version_key[1]
    if (major, minor) in FIX_KEYS:
        fixed = FIX_KEYS[(major, minor)]
        fixed_raw = FIX_TABLE[(major, minor)]
        if version_key >= fixed:
            return ("PATCHED",
                    "Django %s is at or past %s, the fixed release "
                    "for this branch" % (fmt_key(version_key), fixed_raw))
        return ("VULNERABLE",
                "Django %s is below %s, the fixed release for this "
                "branch" % (fmt_key(version_key), fixed_raw))
    if (major, minor) < (5, 2):
        return ("UNKNOWN",
                "Django %s is on an unsupported branch: Django did "
                "not evaluate 5.1, 5.0 or 4.2 for these flaws and says "
                "they may also be affected, and no fixed release "
                "exists on the line. Upgrade to a supported branch "
                "(5.2.20, 6.0.11 or 6.1.4)" % fmt_key(version_key))
    return ("PATCHED",
            "Django %s is past the 6.1 line: the fixes are in main, "
            "so a 6.2 or later build carries them"
            % fmt_key(version_key))


def grade_cve(cve_id, version_key, exposure=None):
    """Grade one version against one CVE.

    Returns (verdict, detail). `exposure` is a dict of signal name
    -> bool, or None when no project was scanned and no operator flag
    was given: then the version verdict stands on its own. When a
    signal is False the flaw's exposure condition is absent from the
    scanned project, so the CVE grades NOT-EXPOSED instead of
    VULNERABLE; the version is still below the fix and the detail
    says so.
    """
    entry = CVE_BY_ID[cve_id]
    (_cve, cvss31, _cvss40, _cwe, _sev, desc, signal) = entry
    verdict, detail = grade_version(version_key)
    if verdict == "VULNERABLE" and exposure is not None:
        if not exposure.get(signal, True):
            return ("NOT-EXPOSED",
                    "Django %s is below the fix for %s (CVSS %s, "
                    "%s), but the exposure signal was not found in "
                    "the scanned project, so this flaw's condition "
                    "is not present here. Upgrade anyway: the code "
                    "changes, the grade changes with it"
                    % (fmt_key(version_key), cve_id, cvss31, desc))
        return ("VULNERABLE",
                "Django %s is vulnerable to %s (CVSS %s, %s). "
                "Fixed in %s; upgrade now (current stable %s)."
                % (fmt_key(version_key), cve_id, cvss31, desc,
                   ", ".join(FIX_TABLE.values()), CURRENT_STABLE))
    if verdict == "VULNERABLE":
        return ("VULNERABLE",
                "Django %s is vulnerable to %s (CVSS %s, %s). "
                "Fixed in %s; upgrade now (current stable %s)."
                % (fmt_key(version_key), cve_id, cvss31, desc,
                   ", ".join(FIX_TABLE.values()), CURRENT_STABLE))
    if verdict == "PATCHED":
        return ("PATCHED",
                "Django %s is at or past the fixed release for %s "
                "(CVSS %s)" % (fmt_key(version_key), cve_id, cvss31))
    return ("UNKNOWN", detail)


def grade_all(version_key, exposure=None):
    """Grade one version against all seven CVEs.

    Returns (overall_verdict, per_cve list of dicts). Overall is
    VULNERABLE if any CVE is, UNKNOWN if any is unknown and none is
    vulnerable, NOT-EXPOSED if every CVE is patched or not exposed,
    PATCHED only when all seven are patched.
    """
    per_cve = []
    for entry in ADVISORIES:
        verdict, detail = grade_cve(entry[0], version_key, exposure)
        per_cve.append({"cve": entry[0], "cvss31": entry[1],
                        "cvss40": entry[2], "cwe": entry[3],
                        "django_severity": entry[4],
                        "fixed": ", ".join(FIX_TABLE.values()),
                        "verdict": verdict, "detail": detail})
    order = {"VULNERABLE": 3, "UNKNOWN": 2, "NOT-EXPOSED": 1,
             "PATCHED": 0}
    overall = "PATCHED"
    for item in per_cve:
        if order[item["verdict"]] > order[overall]:
            overall = item["verdict"]
    return overall, per_cve


# ---------------------------------------------------------------------------
# HTTP helpers: plain GETs only, never a POST, never a payload
# ---------------------------------------------------------------------------

def _http_get(url):
    """One plain GET. Returns (status, headers, body, final_url)."""
    req = urllib.request.Request(url, method="GET")
    req.add_header("User-Agent", USER_AGENT)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.headers, resp.read(262144), resp.url
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(262144)
        except Exception:
            body = b""
        return exc.code, exc.headers, body, exc.url if hasattr(exc, "url") else url
    except Exception as exc:  # DNS failure, refused, timeout
        return None, {}, ("error: %s" % exc).encode(), url


def probe_url(base_url):
    """Probe a live site for Django admin exposure. Returns a result dict.

    At most two plain GETs: the front page and /admin/login/. Django
    does not disclose its version to unauthenticated visitors, so
    this mode cannot grade any CVE — it reports whether the admin
    login page is reachable (the two changelist leaks and the
    Django4Shell-via-admin path all need admin exposure) and says to
    grade locally. The verdict stays UNKNOWN either way.
    """
    base = base_url.rstrip("/")
    result = {"target": base_url, "mode": "url", "version": None,
              "version_source": None, "markers": [],
              "admin_exposed": None, "verdict": "UNKNOWN", "detail": "",
              "per_cve": []}
    status, headers, body, _final = _http_get(base + "/admin/login/")
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    server = ""
    try:
        server = headers.get("Server", "") or ""
    except Exception:
        server = ""
    if status is None:
        result["detail"] = "could not reach %s (%s)" % (base_url, text[:120])
        return result
    markers = []
    low = text.lower()
    admin_page = False
    if status == 200 and "django administration" in low:
        admin_page = True
        markers.append("Django administration login page at /admin/login/")
    if "csrfmiddlewaretoken" in low:
        markers.append("Django CSRF token field in the page")
    if server and "wsgiserver" in server.lower():
        markers.append("Server header %r (Django dev server)" % server)
    if "django" in low and "django administration" not in low:
        markers.append("the string 'django' appears in the page")
    result["markers"] = markers
    result["admin_exposed"] = admin_page
    if admin_page:
        result["detail"] = (
            "the Django admin login page is reachable at %s/admin/login/ "
            "(HTTP 200, 'Django administration'). That is the exposure "
            "the two changelist leaks (CVE-2026-119642, CVE-2026-127929) "
            "and the Django4Shell-via-admin path need — but the version "
            "is not disclosed here, so no CVE can be graded from this "
            "probe. Grade the installed Django locally with --local or "
            "--project-dir" % base)
    elif status in (301, 302, 303, 307, 308):
        result["detail"] = (
            "/admin/login/ redirects (HTTP %s): the admin may be "
            "mounted elsewhere or behind auth. No Django version is "
            "disclosed remotely; grade locally with --local or "
            "--project-dir" % status)
    elif status == 404:
        result["detail"] = (
            "/admin/login/ answers 404: no Django admin at the usual "
            "path on this host. That does not prove Django is absent "
            "(the admin can be mounted elsewhere), and no version is "
            "disclosed remotely; grade locally with --local or "
            "--project-dir")
    else:
        result["detail"] = (
            "/admin/login/ answers HTTP %s. No Django version is "
            "disclosed remotely; grade locally with --local or "
            "--project-dir" % status)
    return result


# ---------------------------------------------------------------------------
# Local install: pip, then importing Django, then django --version
# ---------------------------------------------------------------------------

def _run(cmd):
    """Run a command, return (returncode, stdout) or (None, '')."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=15)
        return proc.returncode, proc.stdout or ""
    except Exception:
        return None, ""


def _version_from_pip():
    """Read the installed Django version from pip.

    Tries `pip show django`, then `pip3 show django`, then
    `python3 -c "import django"`, then `python3 -m django
    --version`. Returns (key, display, source) or (None, None, error).
    """
    for pip in ("pip", "pip3"):
        if shutil.which(pip) is None:
            continue
        code, out = _run([pip, "show", "django"])
        if code == 0:
            match = re.search(r"(?m)^Version:\s*(.+)$", out)
            if match:
                key, display, bare = parse_version(match.group(1))
                if key is not None:
                    return key, display, "%s show django" % pip
                return None, None, ("%s reports Django version %r, "
                                    "which cannot be graded"
                                    % (pip, match.group(1).strip()))
    for python in ("python3", "python"):
        if shutil.which(python) is None:
            continue
        code, out = _run([python, "-c",
                          "import django; print(django.__version__)"])
        if code == 0 and out.strip():
            key, display, bare = parse_version(out.strip())
            if key is not None:
                return key, display, ("%s -c import django" % python)
        code, out = _run([python, "-m", "django", "--version"])
        if code == 0 and out.strip():
            key, display, bare = parse_version(out.strip())
            if key is not None:
                return key, display, ("%s -m django --version" % python)
    return None, None, ("no Django found via pip show, import django "
                        "or python -m django --version")


def check_local(exposure=None):
    """Grade the Django installed on this host. Returns a result dict."""
    result = {"target": "this host", "mode": "local", "version": None,
              "version_source": None, "markers": [],
              "verdict": "UNKNOWN", "detail": "", "per_cve": []}
    key, display, source = _version_from_pip()
    if key is None:
        result["detail"] = (
            "could not read a version locally: %s. Pass --version "
            "with the version from `pip show django`, or point at a "
            "project with --project-dir" % source)
        return result
    result["version"] = display
    result["version_source"] = source
    overall, per_cve = grade_all(key, exposure)
    result["verdict"] = overall
    result["per_cve"] = per_cve
    result["detail"] = _overall_detail(display, overall, per_cve)
    return result


def _overall_detail(display, overall, per_cve):
    vuln = [c["cve"] for c in per_cve if c["verdict"] == "VULNERABLE"]
    if overall == "PATCHED":
        return ("Django %s is at or past the fixed release on its "
                "branch (5.2.20, 6.0.11 or 6.1.4)" % display)
    if overall == "NOT-EXPOSED":
        return ("Django %s is below the fix, but every flaw's "
                "exposure signal was absent from the scanned project, "
                "so nothing here is exposed. Upgrade to %s anyway: "
                "the code changes, the grade changes with it"
                % (display, CURRENT_STABLE))
    if overall == "UNKNOWN":
        return ("Django %s cannot be graded against the fix table: "
                "%s" % (display, per_cve[0]["detail"] if per_cve else
                        "no version to grade"))
    return ("Django %s is vulnerable to %s. Upgrade to %s to close "
            "the whole batch." % (display, ", ".join(vuln),
                                  CURRENT_STABLE))


# ---------------------------------------------------------------------------
# Project scan: pinned version + exposure signals
# ---------------------------------------------------------------------------

# Files worth reading in a project tree. Everything else is skipped.
SCAN_SUFFIXES = {".py", ".html", ".txt", ".toml", ".cfg", ".ini",
                 ".lock", ".md"}
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "env",
             "node_modules", ".tox", ".eggs", "site-packages",
             "dist-packages", ".mypy_cache", ".pytest_cache"}

# requirement-file patterns that pin Django to one version
DJANGO_PIN_RE = re.compile(
    r"""(?im)^\s*django\s*==\s*([0-9][0-9A-Za-z.+-]*)\s*(?:[#;].*)?$""")
DJANGO_RANGE_RE = re.compile(
    r"""(?im)^\s*django\s*(>=|<=|~=|>|<|!=)\s*([0-9][0-9A-Za-z.+-]*)""")
DJANGO_LOCK_RE = re.compile(
    r'''(?i)"django"\s*:\s*\{\s*"version"\s*:\s*"==([^"]+)"''')
DJANGO_TOML_RE = re.compile(
    r'''(?i)["']?django["']?\s*==\s*["']?([0-9][0-9A-Za-z.+-]*)''')
DJANGO_INIT_RE = re.compile(
    r"""VERSION\s*=\s*\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)""")

REQUIREMENT_FILES = ("requirements.txt", "requirements-dev.txt",
                     "requirements/base.txt", "Pipfile", "Pipfile.lock",
                     "pyproject.toml", "setup.py", "setup.cfg")


def _version_from_requirements(project_dir):
    """Read a pinned Django version out of a project's files.

    Accepts `Django==5.2.19` in requirements files, the Pipfile.lock
    `"django": {"version": "==5.2.19"}` form, a `Django==` pin in
    pyproject.toml, and a vendored `django/__init__.py` VERSION
    tuple. A range (`Django>=5.2`) is not a version: it returns
    (None, None, "range ...") so the caller grades UNKNOWN instead of
    guessing. Returns (key, display, source) or (None, None, error).
    """
    root = Path(project_dir)
    for name in REQUIREMENT_FILES:
        path = root / name
        if not path.is_file():
            continue
        try:
            text = path.read_text(errors="replace")
        except Exception:
            continue
        match = DJANGO_PIN_RE.search(text)
        if match:
            key, display, _bare = parse_version(match.group(1))
            if key is not None:
                return key, display, "%s pins Django==%s" % (name, display)
        match = DJANGO_LOCK_RE.search(text)
        if match:
            key, display, _bare = parse_version(match.group(1))
            if key is not None:
                return key, display, "%s pins Django==%s" % (name, display)
        match = DJANGO_TOML_RE.search(text)
        if match:
            key, display, _bare = parse_version(match.group(1))
            if key is not None:
                return key, display, "%s pins Django==%s" % (name, display)
        match = DJANGO_RANGE_RE.search(text)
        if match:
            return None, None, ("%s constrains Django with %s%s, a "
                                "range, not a pinned version — pin an "
                                "exact release to grade it"
                                % (name, match.group(1), match.group(2)))
    # requirements/ directory, one file at a time
    req_dir = root / "requirements"
    if req_dir.is_dir():
        for path in sorted(req_dir.rglob("*.txt")):
            try:
                text = path.read_text(errors="replace")
            except Exception:
                continue
            match = DJANGO_PIN_RE.search(text)
            if match:
                key, display, _bare = parse_version(match.group(1))
                if key is not None:
                    return key, display, ("%s pins Django==%s"
                                          % (path.name, display))
            match = DJANGO_RANGE_RE.search(text)
            if match:
                return None, None, ("%s constrains Django with %s%s, "
                                    "a range, not a pinned version"
                                    % (path.name, match.group(1),
                                       match.group(2)))
    # vendored Django source tree
    init = root / "django" / "__init__.py"
    if init.is_file():
        try:
            text = init.read_text(errors="replace")
        except Exception:
            text = ""
        match = DJANGO_INIT_RE.search(text)
        if match:
            version = "%s.%s.%s" % match.groups()
            key, display, _bare = parse_version(version)
            if key is not None:
                return key, display, ("vendored django/__init__.py "
                                      "VERSION %s" % display)
    return None, None, ("no pinned Django version found in "
                        "requirements.txt, Pipfile.lock, pyproject.toml "
                        "or a vendored django/__init__.py under %s"
                        % project_dir)


def _iter_project_files(project_dir):
    root = Path(project_dir)
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in SCAN_SUFFIXES and path.name not in (
                "requirements.txt", "Pipfile", "Pipfile.lock",
                "pyproject.toml"):
            continue
        yield path


def scan_project(project_dir):
    """Scan a project tree for the exposure signals each flaw needs.

    Returns (exposure dict, files_scanned, notes). Each signal is
    True when its pattern was found anywhere in the tree, False when
    the tree was scanned and the pattern was absent. The scan is a
    text search, not an import: it never executes project code.
    """
    exposure = {"raster": False, "range_in": False,
                "truncatechars": False, "cache": False,
                "admin": False, "admin_onetoone": False, "gis": False}
    notes = []
    files = 0
    admin_found = False
    onetoone_pk = False
    for path in _iter_project_files(project_dir):
        try:
            text = path.read_text(errors="replace")
        except Exception:
            continue
        files += 1
        if "RasterField" in text:
            exposure["raster"] = True
        if "__range" in text or "__in" in text:
            exposure["range_in"] = True
        if "truncatechars_html" in text or "Truncator" in text:
            exposure["truncatechars"] = True
        if ("UpdateCacheMiddleware" in text
                or "FetchFromCacheMiddleware" in text
                or "cache_page" in text):
            exposure["cache"] = True
        if ("django.contrib.admin" in text
                or "admin.site.register" in text
                or "@admin.register" in text):
            admin_found = True
        if ("OneToOneField" in text and "primary_key=True" in text):
            onetoone_pk = True
        if ("django.contrib.gis" in text or "OGRGeometry" in text
                or "GDALRaster" in text):
            exposure["gis"] = True
    exposure["admin"] = admin_found
    exposure["admin_onetoone"] = admin_found and onetoone_pk
    notes.append("scanned %d files under %s" % (files, project_dir))
    if not admin_found:
        notes.append("no django.contrib.admin / admin.site.register "
                     "found: the admin changelist leaks need the admin")
    if exposure["raster"]:
        notes.append("RasterField found in the project: the Django4Shell "
                     "condition is present (check whether the model is "
                     "registered in the admin or exposed via a ModelForm "
                     "or writable serializer)")
    return exposure, files, notes


def check_project_dir(project_dir, exposure_overrides=None):
    """Grade a project directory: pinned version + exposure scan."""
    result = {"target": str(project_dir), "mode": "project-dir",
              "version": None, "version_source": None, "markers": [],
              "verdict": "UNKNOWN", "detail": "", "per_cve": [],
              "exposure": {}, "scan_notes": []}
    key, display, source = _version_from_requirements(project_dir)
    exposure, _files, notes = scan_project(project_dir)
    result["exposure"] = exposure
    result["scan_notes"] = notes
    if exposure_overrides:
        for name, value in exposure_overrides.items():
            if name in exposure:
                exposure[name] = value
    if key is None:
        result["detail"] = (source + ". " + "; ".join(notes) +
                            ". Pass --version with the deployed "
                            "release to grade it anyway")
        return result
    result["version"] = display
    result["version_source"] = source
    overall, per_cve = grade_all(key, exposure)
    result["verdict"] = overall
    result["per_cve"] = per_cve
    result["detail"] = _overall_detail(display, overall, per_cve)
    return result


# ---------------------------------------------------------------------------
# Inventory mode
# ---------------------------------------------------------------------------

def run_inventory(entries, exposure_overrides=None):
    """Grade a fleet. Each entry: {name, url, version, project_dir}.
    Returns a list of result dicts."""
    results = []
    for entry in entries:
        name = entry.get("name") or entry.get("host") or "?"
        if entry.get("url"):
            result = probe_url(entry["url"])
        elif entry.get("project_dir"):
            result = check_project_dir(entry["project_dir"],
                                       exposure_overrides)
        elif entry.get("version"):
            key, display, bare = parse_version(entry["version"])
            if key is None:
                result = {"target": entry["version"], "mode": "version",
                          "version": None, "version_source": "inventory",
                          "markers": [], "verdict": "UNKNOWN",
                          "detail": ("bare version %s carries no patch "
                                     "number and cannot be graded"
                                     % entry["version"]) if bare else
                                    ("%r is not a version string"
                                     % entry["version"]),
                          "per_cve": []}
            else:
                overall, per_cve = grade_all(key, exposure_overrides)
                result = {"target": entry["version"], "mode": "version",
                          "version": display,
                          "version_source": "inventory", "markers": [],
                          "verdict": overall,
                          "detail": _overall_detail(display, overall,
                                                    per_cve),
                          "per_cve": per_cve}
        else:
            result = {"target": name, "mode": "inventory",
                      "version": None, "version_source": None,
                      "markers": [], "verdict": "UNKNOWN",
                      "detail": "inventory entry has no url, version "
                                "or project_dir",
                      "per_cve": []}
        result["name"] = name
        results.append(result)
    return results


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def _advisory_table():
    lines = [
        "Django security releases of 2 Dec 2026 — 6.1.4, 6.0.11 and "
        "5.2.20, seven flaws. No exploitation confirmed and no CISA "
        "KEV entry for any of the seven as of writing; CISA ADP SSVC "
        "records Exploitation: none on all seven.",
        "",
        "  CVE               CVSS 3.1  CVSS 4.0  fixed in",
    ]
    for entry in ADVISORIES:
        cve, cvss31, cvss40, _cwe, _sev, _desc, _signal = entry
        lines.append("  %-17s %-9s %-9s  %s" % (
            cve, cvss31, cvss40, "5.2.20 / 6.0.11 / 6.1.4"))
    lines.append("")
    lines.append("Affected: Django 5.2 before 5.2.20, 6.0 before 6.0.11, "
                 "6.1 before 6.1.4. Unsupported branches (5.1, 5.0, "
                 "4.2) were not evaluated and may also be affected; no "
                 "fixed release exists on those lines.")
    lines.append("Fully patched means the fixed release on your branch. "
                 "Current stable %s (2 Dec 2026)." % CURRENT_STABLE)
    lines.append("")
    lines.append("Traps: the August 2026 fix for CVE-2026-15307 "
                 "(5.2.17 / 6.0.8) closed the spatial-lookup path and "
                 "left the RasterField assignment path open — 5.2.17 "
                 "and 6.0.8 are still vulnerable to both December "
                 "flaws; a bare '5.2' or '6.1' carries no patch number "
                 "and cannot be graded; a requirements range "
                 "(Django>=5.2) is not a pinned version; the 124827 "
                 "fix stops file writes, not SSRF — validate untrusted "
                 "input assigned to RasterField after upgrading.")
    return "\n".join(lines)


ADVISORY_TABLE = _advisory_table()


def format_result(result):
    """One human-readable block for a result dict."""
    lines = []
    name = result.get("name")
    lines.append("[%s] %s" % (result["verdict"],
                              name or result["target"]))
    if result.get("version"):
        lines.append("  version: Django %s (from %s)"
                     % (result["version"],
                        result.get("version_source") or "unknown source"))
    if result.get("admin_exposed") is not None:
        lines.append("  admin: %s"
                     % ("exposed at /admin/login/"
                        if result["admin_exposed"] else
                        "not reachable at /admin/login/"))
    if result.get("markers"):
        lines.append("  markers: %s" % "; ".join(result["markers"]))
    if result.get("version_source") and not result.get("version"):
        lines.append("  version: %s" % result["version_source"])
    if result.get("exposure"):
        found = [k for k, v in result["exposure"].items() if v]
        lines.append("  exposure signals found: %s"
                     % (", ".join(sorted(found)) if found else "none"))
    if result.get("scan_notes"):
        for note in result["scan_notes"]:
            lines.append("  note: %s" % note)
    for item in result.get("per_cve", []):
        lines.append("  %-17s %-5s %-11s %s" % (
            item["cve"], item["cvss31"], item["verdict"],
            "fixed in " + item["fixed"] if item["verdict"] != "PATCHED"
            else "patched"))
    lines.append("  %s" % result["detail"])
    return "\n".join(lines)


def worst_verdict(results):
    order = {"VULNERABLE": 3, "UNKNOWN": 2, "NOT-EXPOSED": 1,
             "PATCHED": 0}
    worst = "PATCHED"
    for result in results:
        if order.get(result["verdict"], 2) > order[worst]:
            worst = result["verdict"]
    return worst


def exit_code_for(verdict):
    return {"PATCHED": 0, "NOT-EXPOSED": 0, "VULNERABLE": 1,
            "UNKNOWN": 2}.get(verdict, 2)


def _grade_version_result(raw, source, exposure=None, name=None):
    key, display, bare = parse_version(raw)
    if key is None:
        result = {"target": raw, "mode": "version", "version": None,
                  "version_source": source, "markers": [],
                  "verdict": "UNKNOWN",
                  "detail": ("bare version %s carries no patch number "
                             "and cannot be graded" % raw.strip())
                            if bare else ("%r is not a version string"
                                         % raw.strip()),
                  "per_cve": []}
    else:
        overall, per_cve = grade_all(key, exposure)
        result = {"target": raw, "mode": "version", "version": display,
                  "version_source": source, "markers": [],
                  "verdict": overall,
                  "detail": _overall_detail(display, overall, per_cve),
                  "per_cve": per_cve}
    if name:
        result["name"] = name
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Detection-only triage for the Django security "
                    "releases of 2 Dec 2026 (6.1.4, 6.0.11, 5.2.20; "
                    "seven CVEs, headlined by CVE-2026-132092 SQL "
                    "injection 9.8 and CVE-2026-124827 Django4Shell). "
                    "Plain reads only: no payloads, no form submits, "
                    "no queries, no crafted requests.")
    parser.add_argument("--version", metavar="VERSION",
                        help="grade a version string, e.g. 5.2.19")
    parser.add_argument("--version-file", metavar="FILE",
                        help="grade one version per line (optionally "
                             "'name version')")
    parser.add_argument("--local", action="store_true",
                        help="grade the Django installed on this host: "
                             "pip show django, then import django, then "
                             "python -m django --version")
    parser.add_argument("--project-dir", metavar="DIR",
                        help="grade a Django project: pinned version "
                             "from requirements / lockfile / pyproject, "
                             "plus an exposure scan of the project tree")
    parser.add_argument("--url", metavar="URL",
                        help="probe a live site (two plain GETs: the "
                             "front page and /admin/login/ — reports "
                             "admin exposure only, Django discloses no "
                             "version remotely)")
    parser.add_argument("--no-gis", action="store_true",
                        help="the project does not use GeoDjango: the "
                             "two GDAL flaws grade NOT-EXPOSED")
    parser.add_argument("--no-admin", action="store_true",
                        help="the admin is not enabled: the two "
                             "changelist leaks grade NOT-EXPOSED")
    parser.add_argument("--no-cache", action="store_true",
                        help="no cache middleware or cache_page: the "
                             "cache-poisoning flaw grades NOT-EXPOSED")
    parser.add_argument("--inventory-json", metavar="FILE",
                        help="grade a fleet from a JSON list")
    parser.add_argument("--list", action="store_true",
                        help="print the advisory table and exit")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    args = parser.parse_args(argv)

    if args.list:
        print(ADVISORY_TABLE)
        return 0

    exposure_overrides = {}
    if args.no_gis:
        exposure_overrides["gis"] = False
        exposure_overrides["raster"] = False
    if args.no_admin:
        exposure_overrides["admin"] = False
        exposure_overrides["admin_onetoone"] = False
    if args.no_cache:
        exposure_overrides["cache"] = False
    exposure = exposure_overrides if exposure_overrides else None

    results = []
    if args.version:
        results.append(_grade_version_result(args.version,
                                             "command line", exposure))
    if args.version_file:
        try:
            lines = Path(args.version_file).read_text(
                errors="replace").splitlines()
        except Exception as exc:
            print("error: could not read %s: %s"
                  % (args.version_file, exc), file=sys.stderr)
            return 3
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            fields = line.split()
            label = fields[0] if len(fields) > 1 else None
            raw = fields[-1]
            results.append(_grade_version_result(raw, args.version_file,
                                                 exposure, label))
    if args.local:
        results.append(check_local(exposure))
    if args.project_dir:
        results.append(check_project_dir(args.project_dir,
                                         exposure_overrides or None))
    if args.url:
        results.append(probe_url(args.url))
    if args.inventory_json:
        try:
            entries = json.loads(Path(args.inventory_json).read_text())
        except Exception as exc:
            print("error: could not read %s: %s"
                  % (args.inventory_json, exc), file=sys.stderr)
            return 3
        results.extend(run_inventory(entries,
                                     exposure_overrides or None))

    if not results:
        parser.print_usage(sys.stderr)
        print("error: give one of --version, --version-file, --local, "
              "--project-dir, --url or --inventory-json", file=sys.stderr)
        return 3

    worst = worst_verdict(results)
    if args.json:
        print(json.dumps({"cves": [e[0] for e in ADVISORIES],
                          "results": results}, indent=2, default=str))
    else:
        for result in results:
            print(format_result(result))
            print()
    return exit_code_for(worst)


if __name__ == "__main__":
    sys.exit(main())
