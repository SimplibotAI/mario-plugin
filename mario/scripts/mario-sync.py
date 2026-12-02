#!/usr/bin/env python3
"""Mario sync: keeps MarioTools/MarioDependence.md and the human's Mario account in step, with no AI.

    python3 MarioTools/mario-sync.py [project folder]
    python3 MarioTools/mario-sync.py --pre-push [project folder]   (a git pre-push hook: reads git's refs on stdin)
    python3 MarioTools/mario-sync.py --force [project folder]      (sends even when nothing changed)
    python3 MarioTools/mario-sync.py --mine [project folder]       (once per computer, after the human's yes: this
                                                                    project is theirs, its list may go to their account)

A list that came with a copied project (a clone, a download) is somebody else's: without that yes, nothing is sent.
A CI job needs no yes: its host gives MARIO_API_KEY to the project's own runs only.

One job, all or nothing:
1. it surveys the project with inventaire.py, next to this file (read only, names only);
2. it adds a row for each new package and each new domain the code calls (In Mario left empty: not watched yet);
3. when the list changed since the last send, or on a push to main or master, it sends the whole list to Mario in
   one call (names only, never a value);
4. it writes Mario's answer in the In Mario column and says the alerts still open.
The list is written in one go (a copy, then a swap), never half. When the send fails, nothing is marked as sent and
the next run sends again. Ten runs do what one run does. It says nothing when there is nothing new.
It never stops a push or a deploy: it always exits 0.
The key: MARIO_API_KEY, else the file ~/.config/mario/key (outside the project, never in a project file).
Standard Python 3.9+ only. Source: https://mario.simplibot.fr/mario-sync.py (MIT).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import date, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
LIST = "MarioDependence.md"
STATE = ".mario-sync.json"  # the fingerprint of the last list sent: names only, safe to commit or to ignore
LOCK = ".mario-sync.lock"
# the projects the human said are theirs on this computer, one path per line: nothing is sent for the others
PROJECTS = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "mario" / "projects"
URL = (os.environ.get("MARIO_URL") or "https://mario.simplibot.fr").rstrip("/")
TIMEOUT = 10
DAYS = 90  # the alerts of the last 90 days: a tool just added comes with the flaws already known
MAIN = re.compile(r"^refs/heads/(main|master)$")
DOMAINS = "Domains the code calls, cited in no row"

TEXT = {
    "en": {"added": "{n} new tool(s) now watched: {names}.",
           "unknown": "{n} new tool(s) not in Mario's catalogue yet (asked for): {names}.",
           "open": "{n} alert(s) still open. Ask your AI: \"handle my Mario alerts\".",
           "new": "just added",
           "written": "{f} updated ({n} row(s)): keep it in your next commit.",
           "copied": "this project came with a Mario list, not linked to your account on this computer: nothing sent. "
                     "If it is yours: python3 MarioTools/mario-sync.py --mine (an AI asks its human first).",
           "nokey": "no key (MARIO_API_KEY, or the file ~/.config/mario/key): nothing sent.",
           "down": "not reachable ({why}): nothing marked as sent, the next run sends again.",
           "refused": "Mario refused the list ({why}): nothing marked as sent.",
           "broken": "skipped ({why})."},
    "fr": {"added": "{n} nouvel(s) outil(s) suivi(s) : {names}.",
           "unknown": "{n} nouvel(s) outil(s) pas encore dans le catalogue de Mario (demande faite) : {names}.",
           "open": "{n} alerte(s) encore ouverte(s). Demande à ton IA : « traite mes alertes Mario ».",
           "new": "ajouté à l'instant",
           "written": "{f} mis à jour ({n} ligne(s)) : garde-le dans ton prochain commit.",
           "copied": "ce projet contient une liste Mario, pas reliée à ton compte sur cet ordinateur : rien d'envoyé. "
                     "S'il est à toi : python3 MarioTools/mario-sync.py --mine (une IA demande d'abord à son humain).",
           "nokey": "pas de clé (MARIO_API_KEY, ou le fichier ~/.config/mario/key) : rien d'envoyé.",
           "down": "injoignable ({why}) : rien n'est marqué envoyé, le prochain passage renvoie.",
           "refused": "Mario a refusé la liste ({why}) : rien n'est marqué envoyé.",
           "broken": "passé ({why})."},
}


def say(lang: str, k: str, **kw):
    print("Mario: " + TEXT[lang][k].format(**kw), file=sys.stderr)


def lang_of(d: dict | None = None, default: str = "") -> str:
    """The human's language: the one of their Mario account (seen in the answer), else default, else the system's."""
    votes = {"fr": 0, "en": 0}  # the majority: a sheet with no text in the account's language may fall back to the other
    for x in (d or {}).get("annuaire") or []:
        for s in x.get("services") or []:
            for k in s.get("description") if isinstance(s.get("description"), dict) else ():
                if k in votes:
                    votes[k] += 1
    if votes["fr"] != votes["en"]:
        return max(votes, key=votes.get)
    return default or ("fr" if (os.environ.get("LANG") or "").lower().startswith("fr") else "en")


def key() -> str:
    k = (os.environ.get("MARIO_API_KEY") or "").strip()
    if k:
        return k
    f = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "mario" / "key"
    try:
        return f.read_text("utf-8").strip()
    except OSError:
        return ""


def root_of(arg: str | None) -> Path:
    """The project: the folder given, else the one this script sits in (MarioTools/..), else the current one."""
    if arg:
        return Path(arg).resolve()
    if HERE.name == "MarioTools":
        return HERE.parent
    return Path.cwd()


def known() -> list:
    try:
        return PROJECTS.read_text("utf-8").splitlines()
    except (OSError, ValueError):
        return []


def remember(root: Path):
    """After the human's yes: their project, on this computer."""
    if str(root) not in known():
        PROJECTS.parent.mkdir(parents=True, exist_ok=True)
        with open(PROJECTS, "a", encoding="utf-8") as f:
            f.write(f"{root}\n")


def worktree_of(root: Path) -> Path | None:
    """The same project in the repository this folder is a git worktree of. The repository must name this worktree
    back: a copied folder can claim to be one, it cannot write in the human's own .git."""
    for d in (root, *root.parents):
        dot = d / ".git"
        if dot.is_dir():
            return None
        if dot.is_file():
            try:
                admin = Path(dot.read_text("utf-8").split("gitdir:", 1)[1].strip()).resolve()
                back = Path((admin / "gitdir").read_text("utf-8").strip())
                if admin.parent.name == "worktrees" and admin.parent.parent.name == ".git" and back.resolve() == dot.resolve():
                    return admin.parent.parent.parent / root.relative_to(d)
            except (OSError, ValueError, IndexError):
                pass
            return None
    return None


def mine(root: Path) -> bool:
    """The human's project, not a list that came with a copy: it would go out with their key, in their account."""
    main = worktree_of(root)
    return str(root) in known() or bool(main and str(main) in known())


def in_ci() -> bool:
    return any(os.environ.get(v) for v in ("CI", "TF_BUILD", "JENKINS_URL", "BUILD_ID"))


def to_main(stdin_text: str) -> bool:
    """A git pre-push hook gets one line per ref: <local ref> <local sha> <remote ref> <remote sha>."""
    for line in stdin_text.splitlines():
        p = line.split()
        if len(p) == 4 and MAIN.match(p[2]) and set(p[1]) != {"0"}:  # a deleted branch sends only zeros
            return True
    return False


def domain_rows(text: str, rows: list, surveys: list, header: list, own: set) -> list:
    """One `service` row for each domain the code calls that no row names, under its registrable name
    (`xyz.supabase.co` gives `supabase.co`): the name Mario's catalogue knows."""
    import inventaire as inv
    _, left, _ = inv.uncovered(text, surveys)
    hosts = next((d for t, _, d in left if t == DOMAINS), {})
    seen, added = set(), []
    for h in sorted(hosts):
        p = h.lower().split(".")
        cut = 3 if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in inv.SECOND_LEVEL else 2
        base = ".".join(p[-cut:])
        if base in seen or inv.squash(inv.brand(h)) in own or re.search(r"[|`\r\n]", h):
            continue
        seen.add(base)
        files = sorted(hosts[h])
        clue = f"`{h}`, " + ", ".join(f"`{f}`" for f in files[:1]) if h != base else ", ".join(f"`{f}`" for f in files[:2])
        value = {"tool": base, "type": "service", "clues": clue}
        added.append("| " + " | ".join(value.get(col, "") for col in header) + " |")
    return added


def tools_of(rows: list) -> list:
    import inventaire as inv
    return list(dict.fromkeys(x for x in (inv.sent(c, h) for _, c, h in rows) if x))


def fingerprint(project: str, tools: list) -> str:
    return hashlib.sha256(json.dumps([project.lower(), sorted(t.lower() for t in tools)]).encode()).hexdigest()[:16]


def write_atomic(path: Path, text: str):
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, "utf-8")
    os.replace(tmp, path)  # one swap: the list is never half written


def send(body: dict, k: str) -> dict:
    req = urllib.request.Request(URL + "/api/v1/alertes", data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {k}", "Content-Type": "application/json",
                                          "User-Agent": "mario-sync/1"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def sync(root: Path, force: bool) -> None:
    import inventaire as inv
    tools_dir = root / "MarioTools"
    md = tools_dir / LIST
    if not md.is_file():
        return  # this project is not on Mario: nothing to say
    state_f = tools_dir / STATE
    try:
        state = json.loads(state_f.read_text("utf-8"))
    except (OSError, ValueError):
        state = {}
    lang = state.get("lang") if state.get("lang") in TEXT else lang_of()
    text = md.read_text("utf-8", "replace")
    try:
        lines, rows = inv.table_of(md)
    except SystemExit as e:
        say(lang, "broken", why=str(e))
        return
    header = rows[-1][2]
    surveys = [inv.survey(root)]
    own = {inv.squash(root.name), inv.squash(inv.project_of(lines, md))}

    # 1. the rows the project gained since the last run (packages, then domains), at the end of the table
    added = inv.package_rows(rows, surveys)
    added += domain_rows(text + "\n" + "\n".join(added), rows, surveys, header, own)
    last = rows[-1][0]
    lines[last + 1:last + 1] = added
    rows = inv.rows_from(lines)  # again, the new rows included
    empty = {i for i, c, h in rows if not c[h.index("in mario")].strip()}

    # 2. the call, only when the list changed or on a push to main
    project = inv.project_of(lines, md)
    tools = tools_of(rows)
    print_ = fingerprint(project, tools)
    if not (force or added or state.get("list") != print_):  # an empty cell Mario already saw: no new call
        return  # nothing new: no call, nothing said
    k = key()
    if not k:
        if added:
            _write(md, lines, text, lang, len(added))
        say(lang, "nokey")
        return
    body = {"projet": project, "outils": tools, "depuis": (date.today() - timedelta(days=DAYS)).isoformat()}
    try:
        d = send(body, k)
    except urllib.error.HTTPError as e:
        try:
            why = json.loads(e.read().decode("utf-8", "replace")).get("erreur") or e.reason
        except ValueError:
            why = e.reason
        if added:
            _write(md, lines, text, lang, len(added))
        say(lang, "refused", why=f"{e.code}, {why}")
        return
    except (urllib.error.URLError, OSError, ValueError) as e:
        if added:
            _write(md, lines, text, lang, len(added))
        say(lang, "down", why=str(getattr(e, "reason", e))[:80])
        return
    if not isinstance(d, dict) or "annuaire" not in d:
        if added:
            _write(md, lines, text, lang, len(added))
        say(lang, "refused", why="unexpected answer")
        return
    lang = lang_of(d, lang)

    # 3. Mario's answer in the In Mario column, then the list and the fingerprint, each in one swap
    new_names = {inv.squash(c[h.index("tool")]) for i, c, h in rows if i in empty}
    before = {i: c[h.index("in mario")].strip() for i, c, h in rows}
    linked, _, maybe, missing = inv.fill_cells(lines, rows, d)
    changed = sum(1 for i, c, h in rows if c[h.index("in mario")].strip() != before[i])  # empty or not: written, or
    # the fingerprint below would hold a slug the file does not, and every run would send again
    if added or changed:
        lines = [re.sub(r"^Last check:.*$", f"Last check: {date.today().isoformat()}", x) for x in lines]
        _write(md, lines, text, lang, len(added) or changed)
    sent_print = fingerprint(project, tools_of(rows))  # what the next run will send: slugs where Mario gave one
    if (state.get("list"), state.get("lang")) != (sent_print, lang):
        write_atomic(state_f, json.dumps({"list": sent_print, "lang": lang}) + "\n")

    # 4. what the human needs to know, and only that
    fresh = sorted({s.get("nom") or s.get("slug") for t, s in linked if inv.squash(t) in new_names})
    if fresh:
        say(lang, "added", n=len(fresh), names=", ".join(fresh))
    services = {inv.squash(c[h.index("tool")]) for _, c, h in rows
                if c[h.index("type")].strip() not in ("library", "dev-tool")} if rows and "type" in rows[0][2] else set()
    lost = [t.replace("`", "") for t in missing + [t for t, _ in maybe]
            if inv.squash(t) in new_names and inv.squash(t) in services]  # a package Mario does not know: no noise
    if lost:
        say(lang, "unknown", n=len(lost), names=", ".join(lost[:5]) + (" ..." if len(lost) > 5 else ""))
    fresh_slugs = {s.get("slug") for t, s in linked if inv.squash(t) in new_names}
    open_ = [f for f in d.get("alertes") or [] if isinstance(f, dict)
             and (not f.get("suivi") or (f.get("suivi") or {}).get("statut") == "en_cours")]
    if open_:
        say(lang, "open", n=len(open_))
        for f in open_[:3]:
            s = f.get("service") or {}
            tag = f" ({TEXT[lang]['new']})" if s.get("slug") in fresh_slugs else ""
            print(f"  - {s.get('nom') or s.get('slug')}{tag}: {str(f.get('titre') or '')[:110]}", file=sys.stderr)


def _write(md: Path, lines: list, before: str, lang: str, n: int):
    after = "\n".join(lines) + "\n"
    if after != before:
        write_atomic(md, after)
        say(lang, "written", f=f"MarioTools/{LIST}", n=n)


def main():
    for flow in (sys.stdout, sys.stderr):  # Python on Windows would write its own code page to whoever reads this
        if hasattr(flow, "reconfigure"):
            flow.reconfigure(encoding="utf-8", errors="replace")
    args = [a for a in sys.argv[1:]]
    force = "--force" in args
    pre_push = "--pre-push" in args
    if "-h" in args or "--help" in args:
        print(__doc__.strip())
        return
    folders = [a for a in args if not a.startswith("--")]
    if pre_push:
        try:
            refs = sys.stdin.read()
        except OSError:
            refs = ""
        if refs.strip():
            force = force or to_main(refs)
        else:  # another hook read git's input first: the branch being pushed is most often the current one
            try:
                head = subprocess.run(["git", "symbolic-ref", "--short", "-q", "HEAD"], capture_output=True,
                                      encoding="utf-8", errors="replace", timeout=10).stdout.strip()
            except (OSError, subprocess.SubprocessError):
                head = ""
            force = force or head in ("main", "master")
    root = root_of(folders[0] if folders else None)
    lock = root / "MarioTools" / LOCK
    if not (root / "MarioTools" / LIST).is_file():
        return
    if "--mine" in args:
        try:
            remember(root)
        except OSError as e:
            say(lang_of(), "broken", why=str(e)[:80])
    if not (mine(root) or in_ci()):
        say(lang_of(), "copied")
        return
    try:  # one run at a time; a lock older than two minutes is a run that died
        if lock.exists() and time.time() - lock.stat().st_mtime > 120:
            lock.unlink(missing_ok=True)
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.close(fd)
    except OSError:  # another run holds it, or the folder is read-only: never run without the lock, never remove another's
        return
    try:
        sync(root, force)
    except Exception as e:  # noqa: BLE001  never stop a push: say it in one line and let it go
        say(lang_of(), "broken", why=f"{type(e).__name__}: {str(e)[:80]}")
    finally:
        try:
            lock.unlink(missing_ok=True)
        except OSError:
            pass


if __name__ == "__main__":
    main()
    sys.exit(0)
