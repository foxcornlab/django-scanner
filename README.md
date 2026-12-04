# `django-scanner`

Detection-only triage for the `Django` security releases of `2 Dec 2026` — `6.1.4`, `6.0.11` and `5.2.20`, seven flaws at once, headlined by a `CVSS 9.8` `SQL` injection. `CVE-2026-132092` is injectable `SQL` in the `range` and `in` lookups: queries involving aliases or key transforms containing percent signs are injectable, `__range` needs more than two right-hand-side values and `__in` needs a bilateral transform. `CVE-2026-124827`, named `Django4Shell`, is a server-side file write through `RasterField` assignment: a user-controlled `name` and a non-default `driver` make `GDAL` write a file where the attacker chooses, and depending on the raster driver that is remote code execution. Grades your version against the fix table for all seven, reads the version off the `Django` installed on the host or pinned in a project's requirements, scans a project tree for the exposure signal each flaw needs, and probes a live site for admin exposure with two plain `GET`s. Nothing here sends a payload, submits a form, runs a query, or sends a crafted request of any kind.

## `What it checks`

Seven `CVE`s, all published `2 Dec 2026`, all fixed by the same three releases. No exploitation had been confirmed and no `CVE` in the batch was in `CISA KEV` when this tool was written; the `CISA ADP SSVC` records list `Exploitation: none` on all seven.

| `CVE` | `CVSS 3.1` | `CVSS 4.0` | `Django` rates it | `What it is` |
| --- | --- | --- | --- | --- |
| `CVE-2026-132092` | `9.8` | `9.3` | `high` | `SQL` injection in `range` and `in` lookups (`CWE-89`), percent signs in aliases or key transforms |
| `CVE-2026-124827` | `8.8` | `8.7` | `high` | `Django4Shell`: `RasterField` assignment file write to `RCE` (`CWE-73`), `GDAL` driver dependent |
| `CVE-2026-115868` | `6.1` | `5.1` | `moderate` | `XSS` in `truncatechars_html` / `Truncator.chars(html=True)` (`CWE-79`) |
| `CVE-2026-125673` | `3.7` | `6.3` | `low` | Cache poisoning via dot segments in request paths (`CWE-41`) |
| `CVE-2026-119642` | `2.7` | `5.1` | `low` | Admin changelist info leak via `pk` alias for `OneToOneField` (`CWE-200`) |
| `CVE-2026-127929` | `2.7` | `5.1` | `low` | Admin changelist info leak via reverse relations (`CWE-200`) |
| `CVE-2026-132809` | `5.3` | `6.9` | `low` | Heap buffer overflow in `OGRGeometry.wkb` over `4GB` (`CWE-131`) |

Affected: `Django 5.2` before `5.2.20`, `6.0` before `6.0.11`, `6.1` before `6.1.4`. Fully patched means the fixed release on your branch. Current stable is `6.1.4` (`2 Dec 2026`).

## `Usage`

```bash
# grade a version string
python3 django_scanner.py --version "5.2.19"
python3 django_scanner.py --version "6.0.11"
python3 django_scanner.py --version "v6.1.3"

# the Django installed on this host: pip show django, then
# import django, then python -m django --version
python3 django_scanner.py --local

# a project: pinned version from requirements / Pipfile.lock /
# pyproject.toml / vendored django/__init__.py, plus an exposure
# scan of the project tree (RasterField, __range/__in,
# truncatechars_html, cache middleware, admin, GIS)
python3 django_scanner.py --project-dir /srv/myapp

# a live site: two plain GETs, the front page and /admin/login/ —
# reports whether the admin login page is exposed. Django discloses
# no version remotely, so this grades UNKNOWN and tells you to
# grade locally
python3 django_scanner.py --url https://example.com

# operator overrides when the scan cannot see the project
python3 django_scanner.py --version "5.2.19" --no-gis
python3 django_scanner.py --version "5.2.19" --no-admin --no-cache

# a whole fleet at once
python3 django_scanner.py --inventory-json fleet.json

# machine output / the advisory summary
python3 django_scanner.py --version "5.2.19" --json
python3 django_scanner.py --list
```

`--local` reads the version the way the install itself records it: `pip show django` first, then `import django` (`django.__version__`), then `python -m django --version`. `--project-dir` reads a pinned version out of `requirements.txt` (including `requirements/*.txt`), `Pipfile.lock` (`"django": {"version": "==5.2.19"}`), `pyproject.toml` (`Django==`), or a vendored `django/__init__.py` `VERSION` tuple, then walks the tree (`.py`, `.html`, `.txt`, `.toml`, `.cfg`, `.ini`, `.lock`) looking for each flaw's exposure signal. The scan is a text search — it never imports or executes project code. `--url` does two plain `GET`s: the front page and `/admin/login/`. A `200` there with `Django administration` in the body means the admin is exposed, which is what the two changelist leaks and the `Django4Shell`-via-admin path need. It cannot grade a version, so the verdict stays `UNKNOWN` and the detail says to grade locally.

Exit codes: `0` patched / not-exposed, `1` vulnerable, `2` unknown, `3` usage error.

## `Traps`

* The August-patch trap. `5.2.17` and `6.0.8` fixed `CVE-2026-15307` in `August 2026` by closing the spatial-lookup path — and left the `RasterField` assignment path open. If you patched in `August` and stopped, you are still vulnerable to both `December` flaws, including `Django4Shell`. The scanner grades any version below the `December` fix `VULNERABLE`, `August` patch or not.
* The one-patch-behind trap. `5.2.19`, `6.0.10` and `6.1.3` are each one release behind the fix and open to all seven. There is no partial credit in this batch: the fix release is the floor.
* The `EOL` trap. `5.1`, `5.0` and `4.2` (including `4.2 LTS`, support ended `April 2026`) were not evaluated by `Django` and get no fixed release. The scanner grades them `UNKNOWN`, not clean — `Django` says they may also be affected, and the only fix is upgrading to a supported branch.
* The bare-version trap. `5.2` or `6.1` with no patch number cannot be graded, and neither can a requirements range (`Django>=5.2`). `pip show django` on the deployed box is the truth; a range in `requirements.txt` is not a version. Pin an exact release.
* The `SSRF`-still-possible trap. The `124827` fix stops the file write, not server-side request forgery: untrusted input assigned to `RasterField` can still make `GDAL` fetch a remote resource. `Django` says so in the advisory. Validate that input after upgrading — the patch alone does not close the `SSRF` half.
* The narrow-`SQLi` trap. `CVE-2026-132092` needs a specific shape: percent signs in an alias or key transform, plus `__range` with more than two values or `__in` with a bilateral transform. Most projects will not have the pattern, which is why `--project-dir` grades it `NOT-EXPOSED` when no `__range` / `__in` use is found at all — but the code scan is a heuristic, not a proof. Version grading is the reliable check; the scan only tells you where to look first.
* The admin-`CVE` trap. `CVE-2026-119642` and `CVE-2026-127929` need a staff account with view permission — an unauthenticated visitor cannot exploit them. They still leak data to any staff account, including a low-privilege one, and the admin login page being reachable is the exposure that matters. `--url` reports exactly that.
* The score trap. Three of the seven look different depending on which number you read. `CVE-2026-124827` is `8.8` (`3.1`) / `8.7` (`4.0`) in the `CVE` record — some press wrote `9.0`, the scanner follows the record. `CVE-2026-125673` is `3.7` (`3.1`, low) against `6.3` (`4.0`, medium); `Django` rates it low. `CVE-2026-132809` is `5.3` (`3.1`) / `6.9` (`4.0`) against a `Django` rating of low. Both numbers are shown in the table so the disagreement is visible, not hidden.
* The `prerelease` trap. `6.1a1`, `6.1b1` and `6.1rc1` are all below `6.1.0` and grade `VULNERABLE`; `6.1.4rc1` is below `6.1.4` and grades `VULNERABLE`. `6.2a1` and later grade `PATCHED` — the fixes are in `main`. A dev install is not automatically a patched install, but this one is, and the scanner says why.

## `Tests`

```bash
python3 -m unittest discover -s tests -v
```

`54` tests: version parsing and ordering (including `Django`-style `a`/`b`/`rc` prereleases, the leading `v`, the bare-version trap and `latest`), grading on every band of all seven `CVE`s (including the `August`-patch trap, the one-patch-behind trap, `EOL` `UNKNOWN` and the `6.2a1` patched case), the exposure combinations (`--no-gis`, `--no-admin`, `--no-cache`, admin without a `OneToOneField` primary key), project scanning (full-exposure fixture, clean project, `Pipfile.lock` / `pyproject.toml` / vendored `django/__init__.py` pins, the requirements-range trap, no version at all), local detection (`pip show`, `import django` fallback, nothing installed), mock-server `--url` probes (admin exposed, admin `404`, unreachable host), inventory mode and `CLI` exit codes.

## `Sources`

* `Django` security releases issued: `6.1.4`, `6.0.11`, and `5.2.20`, `2 Dec 2026` (primary source: the seven flaws, their descriptions, the affected branches and the fix releases) — `https://www.djangoproject.com/weblog/2026/dec/02/security-releases/`
* `CVE` records, `Django Software Foundation` as `CNA`, read through the `CVE` `API` (primary source for scores, vectors, `CWE`s, affected ranges and reporters): `CVE-2026-132092` (`9.8` / `9.3`, `CWE-89`, `Cristian Panaro`), `CVE-2026-124827` (`8.8` / `8.7`, `CWE-73`, `Mohammed Fathy`), `CVE-2026-115868` (`6.1` / `5.1`, `CWE-79`, `JoeCyberTech`), `CVE-2026-125673` (`3.7` / `6.3`, `CWE-41`, `4drez`), `CVE-2026-119642` (`2.7` / `5.1`, `CWE-200`, `JoeCyberTech`), `CVE-2026-127929` (`2.7` / `5.1`, `CWE-200`, `OpenAI`), `CVE-2026-132809` (`5.3` / `6.9`, `CWE-131`, `Zhixi "Jace" Sun`). All seven published `2 Dec 2026`; `CISA ADP SSVC` records `Exploitation: none` on all seven.
* `Cycode`, "`Django4Shell (CVE-2026-124827)`" (`2 Dec 2026` — corroboration of the `RasterField` mechanism, the fix table and the no-`KEV` status)
* `Upwind`, "`Django4Shell: The Half of August's GDAL Fix That Stayed Open`" (`2 Dec 2026` — the `August` fix left the assignment path open; `5.2.17` / `6.0.8` still vulnerable to both `December` flaws)
* `Ostorlab`, "`Django4Shell: GeoDjango RCE, Fixed in 6.1.4`" (`2 Dec 2026` — the `RCE` needs a staff account, a `RasterField` exposed through a `ModelForm` or the admin, and a writable path)
* `InfoWorld`, "`Django urges immediate upgrades after discovery of high-severity RCE flaw`" (`3 Dec 2026` — corroboration of the seven-flaw batch and the `Snyk` `4.0 9.3` score on `CVE-2026-132092`)

Where sources disagree, this scanner follows the `CVE` record and says so. The live disagreements are `CVE-2026-124827` (some press wrote `9.0`; the record scores it `8.8` / `8.7`), `CVE-2026-125673` (`3.1 3.7` low against `4.0 6.3` medium, `Django` rates it low) and `CVE-2026-132809` (`Django` rates it low, the record scores it `5.3` / `6.9` medium). `Snyk`'s `9.3` for `CVE-2026-132092` is its `CVSS 4.0` score and matches the record's `4.0` score; the `3.1` score is `9.8`.

## `Related work`

No public version-grading scanner was indexed for any of these seven `CVE`s as of `4 Dec 2026`, and no `Nuclei` template existed for either headline `CVE` (canonical template paths `404`). No `foxcornlab` scanner covered `Django` before this one. `Acronis Backup CVE-2026-87887` (`KEV` added `3 Dec 2026`, `CVSS 7.5`, unauthenticated information disclosure in the `cPanel`/`Plesk` plugin) was considered and not built: it is disclosure-only, the audience is hosting providers running that one plugin, and grading a plugin build number has no clean local story — the `Django` batch is the better scanner.

## `Thanks to`

* The `Django` team — for shipping one fix table for all seven flaws instead of seven vague ranges, and for spelling out in the advisory that the `124827` fix does not close `SSRF`
* `Mohammed Fathy` (`Robusta Technology Group`) — for reporting `Django4Shell` and tracing it to the assignment path the `August` fix left open
* `Cristian Panaro` — for reporting the `SQL` injection, the `9.8` in the batch
* `JoeCyberTech`, `4drez`, `OpenAI`, `Zhixi "Jace" Sun` — for the other five reports

Educational and defensive use only. This tool detects exposure, it does not exploit anything. If you run `Django` below `5.2.20`, `6.0.11` or `6.1.4`, upgrade to the fixed release on your branch — `5.2.17` and `6.0.8` are not enough — and check whether any `RasterField` in your project is reachable through the admin, a `ModelForm` or a writable serializer, because the `August` patch did not close that path.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.
