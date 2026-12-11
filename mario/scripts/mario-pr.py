#!/usr/bin/env python3
"""Mario pr: checks a pull request before it is merged, with no AI. It fails when the pull request adds or changes a
package that an open Mario alert touches, or whose new version has a known flaw (OSV.dev), and says why in one comment.

This file is a part of the `mario` command (https://marioradar.com/install): `mario check-pr` and `mario ci-key` run it.

    mario check-pr [project]          compares the packages of the lock files between the pull request's base and its
        [--base REF] [--head REF]     head (git only, nothing installed), asks Mario and OSV.dev about the packages
        [--fail-on critical]          added or changed, prints the verdict, and exits 1 when one of them is at or above
        [--comment]                   --fail-on (critical, high, medium, low, never; default critical). A booby-trapped
                                      package (OSV id MAL-..., or a Mario alert "paquet-piege") always fails.
                                      --comment: in GitHub Actions, keeps one comment up to date on the pull request.
    mario ci-key [project]            makes the project's CI key (it only checks pull requests of this project) and
                                      puts it in the GitHub repository as the secret MARIO_CI_KEY with the GitHub CLI
                                      (`gh`), without ever printing it. With no `gh`, only the human, in their own
                                      terminal, sees it once, to paste it in GitHub.

In GitHub Actions (`mario hooks install github-action` writes .github/workflows/mario.yml): nothing runs for a pull
request from a fork (it gets no secret, and its code must not run with one), nor for another event. Without the secret
MARIO_CI_KEY the check still asks OSV.dev (free, no account) and says Mario's alerts were not checked. Mario or OSV.dev
out of reach never fails the pull request: a warning says what was not checked. What leaves the machine: package
names, their registry and version numbers (to Mario and to api.osv.dev), and the comment (to GitHub). Never a value of
a secret, never the code.
Standard Python 3.9+ only. Source: https://marioradar.com/mario-pr.py (MIT).
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
URL = (os.environ.get("MARIO_URL") or "https://marioradar.com").rstrip("/")
OSV = (os.environ.get("MARIO_OSV_URL") or "https://api.osv.dev").rstrip("/")
GITHUB = (os.environ.get("GITHUB_API_URL") or "https://api.github.com").rstrip("/")
CMD = os.environ.get("MARIO_CMD", "").strip()
TIMEOUT = 20
MARK = "<!-- mario-check-pr -->"  # the one comment of Mario on a pull request, found again by this mark
LEVELS = {"low": 1, "medium": 2, "high": 3, "critical": 4, "never": 99}
NAMES = {1: "low", 2: "medium", 3: "high", 4: "critical", 0: "unknown"}
MARIO_LEVELS = {"basse": 1, "moyenne": 2, "haute": 3, "critique": 4}
OSV_LEVELS = {"LOW": 1, "MODERATE": 2, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
# the survey's registry names (inventaire.py) to OSV's ecosystems
OSV_ECO = {"npm": "npm", "pypi": "PyPI", "cargo": "crates.io", "rubygems": "RubyGems", "composer": "Packagist", "go": "Go"}
VULNS_MAX = 150  # details read from OSV for one pull request, booby-trapped packages (MAL-) aside
MARIO_BATCH = 2000  # packages per call to /api/v1/ci/verifier (PAQUETS_MAX of serveur/ci.py)


def cmd(new: str, old: str) -> str:
    return f"{CMD} {new}" if CMD else old


def git(root: Path, *a: str, binary: bool = False):
    r = subprocess.run(["git", "-C", str(root), *a], capture_output=True, timeout=120)
    if r.returncode:
        return None
    return r.stdout if binary else r.stdout.decode("utf-8", "replace").strip()


def load(name: str):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_").removesuffix(".py"), HERE / name)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


# ---------------------------------------------------------------- the packages a pull request adds or changes
def locked(root: Path, ref: str) -> dict:
    """Every package of the lock files of the project at a commit, read from git: {"npm:lodash": {"4.17.21"}}. The
    files are copied to a temporary folder and read by the survey's own reader (inventaire.lock_versions)."""
    import inventaire as inv
    names = git(root, "ls-tree", "-r", "--full-name", "--name-only", ref, "--", ".")
    prefix = git(root, "rev-parse", "--show-prefix") or ""
    if names is None:
        raise SystemExit(f"Mario: cannot read the commit {ref} in {root} (not fetched? In GitHub Actions, the checkout "
                         "needs fetch-depth: 0).")
    with tempfile.TemporaryDirectory() as tmp:
        for path in names.splitlines():
            parts = path.split("/")
            if parts[-1] not in inv.LOCK_FILES or any(p in inv.SKIP_DIRS for p in parts[:-1]):
                continue
            data = git(root, "cat-file", "blob", f"{ref}:{path}", binary=True)
            if data is None or len(data) > 32_000_000:
                continue
            dst = Path(tmp) / path[len(prefix):] if path.startswith(prefix) else Path(tmp) / path
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
        return {k: set(v) for k, v in inv.lock_versions(Path(tmp)).items()}


def changed(before: dict, after: dict) -> list:
    """The packages whose version is new in the pull request: a new package, or a new version of one already there."""
    out = []
    for k in sorted(after):
        eco, name = k.split(":", 1)
        for v in sorted(after[k] - before.get(k, set())):
            out.append({"registre": eco, "nom": name, "version": v, "avant": sorted(before.get(k, set()))})
    return out


# ---------------------------------------------------------------- the two sources
def call(url: str, body=None, headers=None, method=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method or ("POST" if data else "GET"),
                                 headers={"User-Agent": "mario-pr/1", "Accept": "application/json",
                                          **({"Content-Type": "application/json"} if data else {}), **(headers or {})})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        raw = r.read()
        return json.loads(raw.decode("utf-8", "replace")) if raw else {}


def why(e: Exception) -> str:
    if isinstance(e, urllib.error.HTTPError):
        try:
            d = json.loads(e.read().decode("utf-8", "replace"))
            return f"HTTP {e.code}: {d.get('error') or d.get('message') or ''}"[:200]
        except (ValueError, OSError):
            return f"HTTP {e.code}"
    return str(getattr(e, "reason", e))[:120]


def osv_level(v: dict) -> int:
    s = (v.get("database_specific") or {}).get("severity")
    if isinstance(s, str) and s.upper() in OSV_LEVELS:
        return OSV_LEVELS[s.upper()]
    for a in v.get("affected") or []:
        s = (a.get("database_specific") or {}).get("severity") or (a.get("ecosystem_specific") or {}).get("severity")
        if isinstance(s, str) and s.upper() in OSV_LEVELS:
            return OSV_LEVELS[s.upper()]
    return 0  # no level written (a PYSEC record, a GO record): listed, never failing on its own


def nums(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", str(v).split("-")[0].split("+")[0])[:4])


def fixed_in(v: dict, eco: str, name: str, have: str = "") -> list:
    """The fixed versions above the one the pull request brings (0.2.4 is no fix for a 1.2.5): the nearest first."""
    out = []
    for a in v.get("affected") or []:
        p = a.get("package") or {}
        if p.get("ecosystem") != eco or p.get("name") != name:
            continue
        for r in a.get("ranges") or []:
            out += [e["fixed"] for e in r.get("events") or [] if isinstance(e, dict) and e.get("fixed")]
    above = [x for x in set(out) if nums(x) > nums(have)] if have else list(set(out))
    return sorted(above or set(out), key=nums)[:3]


def osv_check(pkgs: list) -> tuple:
    """(findings, error): the known flaws of each version, from OSV.dev (free, no account). MAL- ids are OSV's
    malicious packages: a booby-trapped package."""
    asked = [p for p in pkgs if p["registre"] in OSV_ECO]
    if not asked:
        return [], None
    found, ids = [], {}
    try:
        for i in range(0, len(asked), 1000):
            part = asked[i:i + 1000]
            d = call(OSV + "/v1/querybatch", {"queries": [
                {"package": {"ecosystem": OSV_ECO[p["registre"]], "name": p["nom"]}, "version": p["version"]} for p in part]})
            for p, res in zip(part, d.get("results") or []):
                for v in (res or {}).get("vulns") or []:
                    if v.get("id"):
                        ids.setdefault(v["id"], []).append(p)
        details = {}
        # every booby-trapped package (MAL-) is read, whatever the cap: it always fails; then the others, up to the cap
        traps = [x for x in ids if x.startswith("MAL-")]
        for vid in traps + [x for x in ids if not x.startswith("MAL-")][:VULNS_MAX]:
            details[vid] = call(OSV + "/v1/vulns/" + urllib.parse.quote(vid, safe=""))
    except (urllib.error.URLError, OSError, ValueError) as e:
        return [], f"OSV.dev could not be reached ({why(e)}): the known flaws of the versions were not checked"
    for vid, v in details.items():
        if v.get("withdrawn"):
            continue
        aliases = [a for a in v.get("aliases") or [] if isinstance(a, str)]
        trap = vid.startswith("MAL-") or any(a.startswith("MAL-") for a in aliases)
        for p in ids[vid]:
            found.append({"source": "OSV.dev", "id": vid, "aliases": aliases[:4], "titre": (v.get("summary") or "")[:160],
                          "level": osv_level(v), "trap": trap, "paquet": p, "sure": True,
                          "fixed": fixed_in(v, OSV_ECO[p["registre"]], p["nom"], p["version"]),
                          "lien": f"https://osv.dev/vulnerability/{vid}"})
    left = len(ids) - len(details)
    return found, (f"{left} more OSV records were not read (more than {VULNS_MAX}; every booby-trapped package was)"
                   if left > 0 else None)


def mario_key(root: Path) -> tuple:
    """(key, project id or None). In CI: the CI key alone. On a computer: the CI key when set, else the account key
    (MARIO_API_KEY or ~/.config/mario/key) with the list's Project id."""
    k = (os.environ.get("MARIO_CI_KEY") or "").strip()
    if k:
        return k, None
    if os.environ.get("GITHUB_ACTIONS"):
        return "", None  # in CI the account key is never used for this check
    try:
        sync = load("mario-sync.py")
        k = sync.key()
        lst = sync.list_of(root)
        pid = sync.project_id_of(lst.read_text("utf-8", "replace").splitlines()) if lst.is_file() else None
    except Exception:  # noqa: BLE001  the check never breaks on the local helper
        return "", None
    return (k, pid) if k and pid and pid != "new" else ("", None)


def mario_check(root: Path, pkgs: list) -> tuple:
    """(findings, error, project name): Mario's open alerts of this project on these packages."""
    k, pid = mario_key(root)
    if not k:
        return [], ("no MARIO_CI_KEY secret: Mario's alerts were not checked (" +
                    cmd("ci-key", "python3 mario/mario ci-key") + " sets it)"), None
    asked = [{"registre": p["registre"], "nom": p["nom"], "version": p["version"]} for p in pkgs]
    alerts, d = [], {}
    try:
        for i in range(0, len(asked), MARIO_BATCH):  # the API reads 2000 packages per call: send them all, in parts
            body = {"paquets": asked[i:i + MARIO_BATCH]}
            if pid:
                body["projet_id"] = pid
            d = call(URL + "/api/v1/ci/verifier", body, {"Authorization": f"Bearer {k}"})
            alerts += d.get("alertes") or []
    except (urllib.error.URLError, OSError, ValueError) as e:
        return [], f"Mario could not be reached ({why(e)}): its alerts were not checked", None
    out = []
    for a in alerts:
        out.append({"source": "Mario", "id": a.get("id"), "aliases": [], "titre": (a.get("titre") or "")[:160],
                    "level": MARIO_LEVELS.get(str(a.get("gravite") or "").lower(), 0),
                    "trap": a.get("categorie") == "paquet-piege", "paquet": a.get("paquet") or {},
                    "sure": a.get("version_touchee") is True, "fixed": (a.get("corrigees") or [])[:3],
                    "exploited": a.get("statut") == "exploitee", "lien": d.get("tableau") or URL + "/dashboard"})
    return out, None, (d.get("projet") or {}).get("nom")


# ---------------------------------------------------------------- the verdict and the comment
def verdict(findings: list, fail_on: str) -> list:
    """The findings that fail the pull request: a booby-trapped package always; else a sure match at or above the
    threshold. A Mario alert whose version Mario cannot compare is listed, "check by hand", and does not fail."""
    limit = LEVELS[fail_on]
    return [f for f in findings if f["trap"] or (f["sure"] and f["level"] >= limit)]


def cell(x) -> str:
    return str(x or "").replace("|", "\\|").replace("\n", " ").strip()


def comment(pkgs: list, findings: list, failing: list, errors: list, fail_on: str, project, base: str) -> str:
    out = [MARK]
    if failing:
        out.append(f"### Mario: this pull request adds {len({(f['paquet'].get('nom'), f['paquet'].get('version')) for f in failing})} "
                   "package version(s) with a known problem\n")
    elif findings:
        out.append("### Mario: nothing at or above the threshold, some things to know\n")
    else:
        out.append("### Mario: no known problem in the packages of this pull request\n")
    if findings:
        out.append("| | Package | Version | Problem | Severity | Fixed in | Source |\n|---|---|---|---|---|---|---|")
        order = sorted(findings, key=lambda f: (f not in failing, not f["trap"], -f["level"], f["paquet"].get("nom") or ""))
        for f in order:
            p = f["paquet"]
            mark = "FAILS" if f in failing else ("check by hand" if not f["sure"] else "below threshold")
            sev = "booby-trapped package" if f["trap"] else NAMES.get(f["level"], "unknown")
            if f.get("exploited"):
                sev += ", exploited"
            ident = f"[{f['id']}]({f['lien']})" if f["source"] == "OSV.dev" else f"alert {f['id']}"
            out.append(f"| {mark} | {cell(p.get('nom'))} ({cell(p.get('registre'))}) | {cell(p.get('version'))} | "
                       f"{ident}: {cell(f['titre'])} | {sev} | {cell(', '.join(f['fixed'])) or 'none known'} | {f['source']} |")
        out.append("")
    if failing:
        out.append("**What to do**: in this pull request, move each package marked FAILS to a fixed version (the "
                   "\"Fixed in\" column), or take it out, then push again: this check runs again by itself. A "
                   "booby-trapped package has no safe version: remove it, and treat the computers and CI that "
                   "installed it as exposed (change the secrets they could read).\n")
    seen = len(pkgs)
    out.append(f"Checked: {seen} package version(s) added or changed since `{base[:12]}`, against "
               + (f"Mario's open alerts for **{cell(project)}** and " if project else "")
               + "the known flaws of each version (OSV.dev). Fails at `" + fail_on + "` and above (`fail-on`), and "
               "always on a booby-trapped package (OSV `MAL-`).")
    for e in errors:
        out.append(f"\n> Not checked: {e}.")
    out.append("\n<sub>Mario, https://marioradar.com. This comment is updated at each push of the pull request.</sub>")
    return "\n".join(out) + "\n"


def gh_comment(event: dict, text: str, post_new: bool) -> str:
    """Keeps one comment: updates the one with the mark, else posts one (only when there is something to say)."""
    token = (os.environ.get("GITHUB_TOKEN") or "").strip()
    repo = os.environ.get("GITHUB_REPOSITORY") or ""
    n = (event.get("pull_request") or {}).get("number")
    if not (token and repo and n):
        return "no GITHUB_TOKEN or pull request number: no comment"
    h = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    try:
        mine = None
        for page in range(1, 11):
            got = call(f"{GITHUB}/repos/{repo}/issues/{n}/comments?per_page=100&page={page}", headers=h)
            for c in got if isinstance(got, list) else []:
                if MARK in (c.get("body") or "") and (c.get("user") or {}).get("type") == "Bot":
                    mine = c
            if not isinstance(got, list) or len(got) < 100:
                break
        if mine:
            if (mine.get("body") or "").strip() != text.strip():
                call(f"{GITHUB}/repos/{repo}/issues/comments/{mine['id']}", {"body": text}, h, method="PATCH")
                return "comment updated"
            return "comment already up to date"
        if not post_new:
            return "nothing to say, no comment posted"
        call(f"{GITHUB}/repos/{repo}/issues/{n}/comments", {"body": text}, h)
        return "comment posted"
    except (urllib.error.URLError, OSError, ValueError) as e:
        return f"the comment could not be written ({why(e)}; the job needs `pull-requests: write`)"


def root_of(arg) -> Path:
    """The project: the folder given, else the one this file sits in (mario/lib/ or MarioTools/), else the current one."""
    if arg:
        return Path(arg).resolve()
    if HERE.name == "MarioTools" or (HERE.name == "lib" and HERE.parent.name == "mario" and (HERE.parent / "tools.md").is_file()):
        return HERE.parent if HERE.name == "MarioTools" else HERE.parent.parent
    return Path.cwd().resolve()


def check(a) -> int:
    root = root_of(a.project)
    event = {}
    if os.environ.get("GITHUB_ACTIONS"):
        name = os.environ.get("GITHUB_EVENT_NAME") or ""
        if name != "pull_request":
            print(f"::notice title=Mario::Nothing to check for a '{name}' event: the check runs on pull requests.")
            return 0
        try:
            event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text("utf-8"))
        except (KeyError, OSError, ValueError):
            print("::warning title=Mario::No event file: the pull request was not checked.")
            return 0
        pr = event.get("pull_request") or {}
        head_repo = ((pr.get("head") or {}).get("repo") or {}).get("full_name")
        if head_repo != (event.get("repository") or {}).get("full_name"):
            print("::notice title=Mario::Pull request from a fork: not checked (it gets no secret, and its code never "
                  "runs with one).")
            return 0
    base = a.base or ((event.get("pull_request") or {}).get("base") or {}).get("sha")
    if not base:
        base = next((b for b in ("origin/HEAD", "origin/main", "origin/master", "main", "master")
                     if git(root, "rev-parse", "--verify", "-q", b + "^{commit}")), None)
    if not base:
        print("Mario: no base to compare with: give --base <branch or commit>.", file=sys.stderr)
        return 2
    if not git(root, "rev-parse", "--verify", "-q", base + "^{commit}"):
        git(root, "fetch", "--no-tags", "--depth=1", "origin", base)  # a shallow checkout: fetch the base only
    head = a.head or "HEAD"
    fork_point = git(root, "merge-base", base, head)  # what the branch changed, not what main got since
    if not fork_point and git(root, "rev-parse", "--is-shallow-repository") == "true":
        git(root, "fetch", "--no-tags", "--unshallow", "origin")  # a checkout with no history (fetch-depth 1)
        git(root, "fetch", "--no-tags", "origin", base)
        fork_point = git(root, "merge-base", base, head)
    warn = None
    if not fork_point:
        fork_point = base
        warn = ("no common commit found with the base: compared with the tip of the base, so a package the base "
                "updated since may show here as changed (give the checkout fetch-depth: 0)")
    pkgs = changed(locked(root, fork_point), locked(root, head))
    findings, errors, project = [], [warn] if warn else [], None
    if pkgs:
        f1, e1 = osv_check(pkgs)
        f2, e2, project = mario_check(root, pkgs)
        findings = f2 + f1
        errors += [e for e in (e2, e1) if e]
    failing = verdict(findings, a.fail_on)
    text = comment(pkgs, findings, failing, errors, a.fail_on, project, fork_point)
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        try:
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as s:
                s.write(text)
        except OSError:
            pass
    if os.environ.get("MARIO_PR_COMMENT_FILE"):  # for a test: the comment as it would be posted
        Path(os.environ["MARIO_PR_COMMENT_FILE"]).write_text(text, "utf-8")
    for e in errors:
        print(f"::warning title=Mario::Not checked: {e}" if os.environ.get("GITHUB_ACTIONS") else f"Mario: not checked: {e}")
    if a.comment and os.environ.get("GITHUB_ACTIONS"):
        print("Mario: " + gh_comment(event, text, post_new=bool(findings or errors)))
    if failing:
        print(f"::error title=Mario::{len(failing)} problem(s) at or above '{a.fail_on}' in the packages of this pull "
              "request: see the comment" if os.environ.get("GITHUB_ACTIONS") else
              f"Mario: FAIL, {len(failing)} problem(s) at or above '{a.fail_on}'")
        return 1
    print("Mario: ok" + (f", {len(findings)} thing(s) below the threshold" if findings else ""))
    return 0


# ---------------------------------------------------------------- the CI key
def github_repo(root: Path) -> str | None:
    for line in (git(root, "remote", "-v") or "").splitlines():
        m = re.search(r"github\.com[:/]+([\w.-]+/[\w.-]+?)(?:\.git)?(?:\s|$)", line)
        if m:
            return m.group(1)
    return None


def ci_key(a) -> int:
    root = root_of(a.project)
    sync = load("mario-sync.py")
    k = sync.key()
    if not k:
        print("Mario: no key on this computer. The human runs, in their own terminal: " + cmd("login", "python3 mario/mario login"))
        return 2
    lst = sync.list_of(root)
    pid = sync.project_id_of(lst.read_text("utf-8", "replace").splitlines()) if lst.is_file() else None
    if not pid or pid == "new":
        print(f"Mario: {root} has no Project id yet: connect it first ({cmd('connect', 'python3 mario/mario connect')}).")
        return 2
    repo = github_repo(root)
    gh = shutil.which("gh")
    human = sys.stdin.isatty() and sys.stdout.isatty()
    if not (gh and repo) and not human:
        # checked before a key is made: a new key stops the old one, it must not be made for nobody to see
        print("Mario: the GitHub CLI (gh) is not here" + ("" if repo else " or the project has no GitHub remote") +
              ", so the key could only be shown, and only to the human. The human runs, in their own terminal: "
              + cmd(f'ci-key "{root}"', f'python3 mario/mario ci-key "{root}"'))
        return 2
    try:
        d = call(URL + "/api/v1/projets/ci", {"projet_id": pid}, {"Authorization": f"Bearer {k}"})
    except (urllib.error.URLError, OSError, ValueError) as e:
        print(f"Mario: the CI key could not be made ({why(e)}).")
        return 1
    new = d.get("cle") or ""
    if gh and repo:
        r = subprocess.run([gh, "secret", "set", "MARIO_CI_KEY", "--repo", repo], input=new, capture_output=True,
                           text=True, timeout=60)
        if r.returncode == 0:
            print(f"Mario: the secret MARIO_CI_KEY is set in {repo} (a new key, not shown; the one before stopped). It only "
                  f"checks the pull requests of the project {(d.get('projet') or {}).get('nom')}.")
            return 0
        print(f"Mario: gh could not set the secret ({(r.stderr or '').strip()[:160]}).")
        if not human:
            print("The key made is not shown. The human runs, in their own terminal: " + cmd(f'ci-key "{root}"', "python3 mario/mario ci-key"))
            return 1
    print("\nYour CI key for this project (shown once, here only; never paste it in a file or a conversation):\n\n  "
          + new + "\n\nIn GitHub: the repository > Settings > Secrets and variables > Actions > New repository secret, "
          "name MARIO_CI_KEY, paste it, Add secret. It only checks this project's pull requests; running this again "
          "makes a new one and stops this one.")
    return 0


def main() -> int:
    for flow in (sys.stdout, sys.stderr):
        if hasattr(flow, "reconfigure"):
            flow.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser(prog=CMD or "mario-pr.py", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="what")
    c = sub.add_parser("check", prog=cmd("check-pr", "mario-pr.py check"), help="check a pull request (mario check-pr)")
    c.add_argument("project", nargs="?")
    c.add_argument("--base")
    c.add_argument("--head")
    c.add_argument("--fail-on", default=os.environ.get("MARIO_FAIL_ON") or "critical", choices=list(LEVELS))
    c.add_argument("--comment", action="store_true")
    k = sub.add_parser("ci-key", prog=cmd("ci-key", "mario-pr.py ci-key"), help="make the CI key and put it in GitHub (mario ci-key)")
    k.add_argument("project", nargs="?")
    a = p.parse_args()
    if a.what == "check":
        return check(a)
    if a.what == "ci-key":
        return ci_key(a)
    print(__doc__.strip())
    return 2


if __name__ == "__main__":
    sys.exit(main())
