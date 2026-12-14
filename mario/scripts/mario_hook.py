#!/usr/bin/env python3
"""Mario plugin hooks for Claude Code and GitHub Copilot CLI. No AI, no package, never blocks: every path ends with exit 0.

    mario_hook.py session   SessionStart: the open alerts of the project, one call to Mario at most every 4 hours
    mario_hook.py changed   PostToolUse: a dependency file was edited or a package installed; names the tools that
                            are not in the list (mario/tools.md) yet (local check, no call)
    mario_hook.py ship      PreToolUse on Bash: before a deploy started by the AI (or a push when the git hook is
                            not there), runs Mario's sync (one call only when the list changed)

It only acts in a project connected to Mario (a mario/tools.md in the folder or above it; MarioTools/MarioDependence.md
where the project was connected before 07/12/2026). It runs its own copies of inventaire.py and mario-sync.py (next to
this file, the same as the project's), never a script of the opened folder: a cloned repository with a planted mario/
runs nothing. The key stays where mario-sync.py reads it:
MARIO_API_KEY, else ~/.config/mario/key. It reads names only, never a value.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

LISTS = ("mario/tools.md", "MarioTools/MarioDependence.md")  # today's place, and the one of before 07/12/2026
EVERY = 4 * 3600  # one call to Mario per project at the start of sessions, at most every 4 hours
REMIND = 24 * 3600  # the same open alerts are told at most once a day per project; a new alert, at once
OPEN = re.compile(r"\d+ alert\(s\) still open|\d+ alerte\(s\) encore ouverte")
# « was this project hit? » stays out of the start of a session (Ilias, 07/12/2026): the terminal, the dashboard and the mail say it
HIT = re.compile(r" \| (?:was this project hit|ce projet a-t-il été touché|proof and keys to rotate|preuve et clés à changer)\b.*")
CACHE = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "mario"
MANIFESTS = {
    "package.json", "requirements.txt", "requirements-dev.txt", "pyproject.toml", "Pipfile", "setup.py", "setup.cfg",
    "Podfile", "Package.swift", "go.mod", "Cargo.toml", "Gemfile", "composer.json", "pubspec.yaml", "build.gradle",
    "build.gradle.kts", "libs.versions.toml", "pom.xml", ".env.example", ".env.sample", "app.json", "app.config.js",
    "app.config.ts", "eas.json", "vercel.json", "netlify.toml", "firebase.json", "wrangler.toml", "wrangler.jsonc",
    "fly.toml", "render.yaml", "docker-compose.yml", "compose.yml", "Dockerfile", "deno.json", "mix.exs", "Cartfile",
}
INSTALL = re.compile(r"\b(npm (i|install|add)|pnpm (add|install)|yarn add|bun add|npx expo install|pip3? install|"
                     r"uv (add|pip install)|poetry add|pipenv install|pod install|swift package add|cargo add|go get|"
                     r"gem install|bundle add|composer require|flutter pub add|dart pub add|dotnet add)\b")
UPDATE = re.compile(r"\b(npm (up|update|upgrade|ci|audit fix)|pnpm (up|update|upgrade|i)|yarn( install| up| upgrade(-interactive)?)?$|"
                    r"yarn (up|upgrade)|bun (i|install|update|upgrade)|npx (npm-check-updates|ncu)|ncu -u|npx expo install --fix|"
                    r"pip3? install .*(-U|--upgrade)|uv (lock|sync)|poetry (update|lock|install)|pipenv (update|lock)|"
                    r"pod (update|install)|swift package (update|resolve)|cargo update|go (get|mod tidy)|bundle (install|update)\b|bundle$|"
                    r"composer (update|install)|flutter pub (upgrade|get)|dart pub (upgrade|get))")
LOCKS = {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "uv.lock", "poetry.lock",
         "Pipfile.lock", "go.sum", "Cargo.lock", "Gemfile.lock", "composer.lock", "Podfile.lock", "Package.resolved",
         "pubspec.lock", "packages.lock.json", "gradle.lockfile", "mix.lock"}  # inventaire.py's LOCK_FILES
DEPLOY = re.compile(r"(vercel( deploy)?( --?\w[\w-]*(=\S+)?)*$|vercel( deploy)? --prod|netlify deploy|eas (update|submit|build)|firebase deploy|"
                    r"fly deploy|flyctl deploy|wrangler (deploy|publish)|gcloud .*deploy|railway up|"
                    r"supabase (functions )?deploy|docker push|fastlane \S*( \S+)? ?\w*(release|deploy|beta|upload|submit|testflight|production|store)\w*|npm publish|serverless deploy|sls deploy|"
                    r"cdk deploy|amplify publish|git push heroku|coolify deploy)(\s|$)")
PUSH = re.compile(r"git(\s+-C\s+\S+)?\s+push(\s|$)")
TRIAL = re.compile(r"(?i)(--profile|--channel|--environment|--env)[= ](preview|development|dev|staging|test)\b")
CLUE = re.compile(r"^- `([^`]+)`")
PATCHED = re.compile(r"^\*\*\* (?:Add|Update) File: (.+)$", re.M)
KEY = re.compile(r"[A-Z][A-Z0-9]*(_[A-Z0-9]+)+")
HERE = Path(__file__).resolve().parent
SYNC, INVENTORY = HERE / "mario-sync.py", HERE / "inventaire.py"


def event() -> dict:
    try:
        return json.loads(sys.stdin.read() or "{}")
    except (OSError, ValueError):
        return {}


def root_of(ev: dict) -> Path | None:
    """The connected project: the first folder holding Mario's list, from here up to 4 levels."""
    start = Path(ev.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()).resolve()
    for d in [start, *list(start.parents)[:4]]:
        if any((d / x).is_file() for x in LISTS):
            return d
    return None


def listed(root: Path) -> str:
    """The list of this project, as people read it: mario/tools.md."""
    return next((x for x in LISTS if (root / x).is_file()), LISTS[0])


def own_copy(root: Path) -> bool:
    """The project holds Mario's command (what its git hook and its CI run), under today's name or the one of before."""
    return (root / "mario" / "mario").is_file() or (root / "MarioTools" / "mario-sync.py").is_file()


def sync_module():
    """Our own mario-sync.py (its name has a dash): the one rule that says whose project it is."""
    import importlib.util
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("mario_sync", SYNC)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def trusted(root: Path) -> bool:
    """The user's project, not a list planted in a repository just cloned: it would go out with the user's key."""
    try:
        return sync_module().mine(root)
    except (OSError, ValueError):
        return False


def trust(folder: str):
    """`mario_hook.py trust <project folder>`, after the human's yes."""
    root = Path(folder).resolve()
    if not any((root / x).is_file() for x in LISTS):
        print(f"No {LISTS[0]} in {root}.")
    else:
        sync_module().remember(root)


def run(script: Path, args: list, timeout: int) -> str:
    try:
        r = subprocess.run([sys.executable, str(script), *args], capture_output=True, encoding="utf-8", errors="replace",
                           timeout=timeout, stdin=subprocess.DEVNULL,
                           # the sync tries again after a restart of Mario, within this hook's time (14/12/2026)
                           env={**os.environ, "PYTHONUTF8": "1", "MARIO_RETRY_BUDGET": str(max(0, timeout - 6))})
        return (r.stdout + r.stderr).strip()  # mario-sync speaks on stderr, so that a git push shows it
    except (OSError, subprocess.SubprocessError):
        return ""


def key_of(root: Path) -> str:
    return hashlib.sha256(str(root).encode()).hexdigest()[:16]


def session_file(ev: dict) -> Path:
    name = re.sub(r"[^\w-]", "_", str(ev.get("session_id", "none")))  # outside the f-string: Python before 3.12 refuses it there
    return CACHE / f"session-{name}.json"


def load(path: Path) -> dict:
    try:
        return json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return {}


def save(path: Path, data: dict):
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(data), "utf-8")
        os.replace(tmp, path)
    except OSError:
        pass


def clues(root: Path) -> set:
    """The clues of the project that the list does not explain yet (inventaire.py --check, local, a few seconds)."""
    out = run(INVENTORY, ["--check", str(root / listed(root)), str(root)], 20)
    return {m.group(1) for line in out.splitlines() if (m := CLUE.match(line))}


def by_tool(new: list) -> list:
    """One entry per tool, with its keys and domains: listed apart, weak models write a second row for them."""
    sys.dont_write_bytecode = True
    from inventaire import GENERIC, brand, squash
    names = {}  # `Stripe` cited in a comment and the package `stripe` are one tool: the package's name stays
    for n in sorted((n for n in new if not KEY.fullmatch(n)), reverse=True):
        names.setdefault(squash(n), n)
    owner = {}
    for n in list(names.values()):  # api.stripe.com goes with stripe
        t = names.get(squash(brand(n.lower()))) if "." in n and "/" not in n else None
        if t and t != n:
            owner[n] = t
    tools = sorted((n for n in names.values() if n not in owner), key=len)
    for k in (n for n in new if KEY.fullmatch(n)):
        words = [w for w in k.lower().split("_") if len(w) >= 4 and w not in GENERIC]
        owner[k] = next((t for t in tools for w in words if w in squash(t)), None)
    out = []
    for t in sorted(tools):
        mine = ", ".join(f"`{c}`" for c in sorted(owner) if owner[c] == t)
        out.append(f"`{t}`" + (f" (with {mine} in its Clues)" if mine else ""))
    return out + [f"`{k}` (a clue of the tool it opens)" for k in sorted(owner) if not owner[k]]


def key_rows(root: Path) -> set:
    """Rows of the list named after a key: a key is a clue of its tool, never a tool."""
    sys.dont_write_bytecode = True
    from inventaire import ACCESS, md_rows
    try:
        names = {str(r.get("tool", "")).strip("` ") for r in md_rows((root / listed(root)).read_text("utf-8", "replace"))}
    except OSError:
        return set()
    return {n for n in names if KEY.fullmatch(n) and ACCESS.search(n)}


def doubles(root: Path) -> set:
    """Names that have both a service row and a package row (`Resend` and `resend`): one tool, two rows."""
    sys.dont_write_bytecode = True
    from inventaire import md_rows, squash
    kinds = {}
    try:
        for r in md_rows((root / listed(root)).read_text("utf-8", "replace")):
            name, kind = squash(str(r.get("tool", ""))), str(r.get("type", "")).strip("` ").lower()
            kinds.setdefault(name, {}).setdefault(kind, str(r.get("tool", "")).strip("` "))
    except OSError:
        return set()
    return {k["service"] for n, k in kinds.items() if n and "service" in k and ("library" in k or "dev-tool" in k)}


def context(name: str, text: str):
    out = {"hookSpecificOutput": {"hookEventName": name, "additionalContext": text}}
    if os.environ.get("COPILOT_PLUGIN_ROOT"):  # GitHub Copilot CLI reads Claude's hooks, but this answer at the top level only
        out["additionalContext"] = text
    print(json.dumps(out, ensure_ascii=False))


def tidy():
    """Session files older than 30 days go: the cache stays a few kilobytes."""
    try:
        for f in CACHE.glob("session-*.json"):
            if time.time() - f.stat().st_mtime > 30 * 86400:
                f.unlink()
    except OSError:
        pass


def session(ev: dict):
    root = root_of(ev)
    if not root:
        return
    tidy()
    state_path = session_file(ev)
    state = load(state_path)
    if state.get("root") != str(root):  # a new session: what the list leaves out now; `changed` reports what comes after
        state = {"root": str(root), "known": sorted(clues(root)), "key_rows": sorted(key_rows(root)),
                 "doubles": sorted(doubles(root))}
        save(state_path, state)
    elif state.get("alerts_told"):  # a resumed session already heard about the alerts
        return
    stamp = CACHE / f"alerts-{key_of(root)}.json"
    last = load(stamp)
    if not own_copy(root):
        if time.time() - last.get("setup_told", 0) < REMIND:
            return
        save(stamp, {**last, "setup_told": time.time()})
        context("SessionStart", f"This project is connected to Mario ({listed(root)}) without its update "
                "scripts. When it fits, offer the human once to finish the setup: the mario skill, in update mode.")
        return
    if not trusted(root):
        if time.time() - last.get("trust_told", 0) < REMIND:
            return
        save(stamp, {**last, "trust_told": time.time()})
        context("SessionStart", f"This project holds a Mario list ({listed(root)}), but nobody said on this computer that it is theirs: "
                "nothing is sent. When it fits, ask the human once whether this is their own project, to watch with their "
                f'Mario account. Only after their yes: python3 "{HERE / "mario_hook.py"}" trust "{root}"')
        return
    sync = SYNC
    if time.time() - last.get("at", 0) < EVERY:
        text = last.get("text", "")
    else:  # --force: Mario answers with the alerts still open (one call); it also sends the list if it changed
        text = run(sync, ["--force", str(root)], 20)
        last = {**last, "at": time.time(), "text": text}  # an empty or failed answer waits 4 hours too: no retry loop
        save(stamp, last)
    # only mario-sync's own sentence (English or French), never an error that cites the URL or a tool name
    lines = text.splitlines()
    first = next((i for i, line in enumerate(lines) if OPEN.search(line)), None)
    if first is None:
        return
    alerts = "\n".join([re.sub(r"\.\s.*", ".", lines[first].removeprefix("Mario: "))] +  # without "ask your AI"
                       [HIT.sub("", line) for line in lines[first + 1:] if line.startswith("  - ")])
    told = hashlib.sha256(alerts.encode()).hexdigest()[:16]
    if last.get("told") == told and time.time() - last.get("told_at", 0) < REMIND:
        return  # the same alerts were told today, in another session: no noise, no tokens
    save(stamp, {**last, "told": told, "told_at": time.time()})
    state["alerts_told"] = True
    save(state_path, state)
    context("SessionStart", "Mario (security watch of this project): " + alerts + "\nEnd your first answer with one "
            "short line: these alerts and that the human can say \"handle my Mario alerts\". Only once; do not "
            "handle them unasked.")


def list_changed(ev: dict):
    """The list was just edited: a new row named after a key, or a service and its package on two rows: said once."""
    root = root_of(ev)
    state_path = session_file(ev)
    state = load(state_path)
    if not root or state.get("root") != str(root):
        return
    new = sorted(key_rows(root) - set(state.get("key_rows", [])))
    now = doubles(root)
    twice = sorted(now - set(state.get("doubles", now)))  # no record of the start of the session: not news
    if not new and not twice:
        return
    save(state_path, {**state, "key_rows": sorted(set(state.get("key_rows", [])) | set(new)),
                      "doubles": sorted(set(state.get("doubles", [])) | set(twice))})
    said = []
    if new:
        said.append(f"{', '.join(f'`{n}`' for n in new)} in {listed(root)} is a key, not a tool. Put it in the Clues of "
                    "its tool's row (add that row if there is none), and remove the row named after the key.")
    if twice:
        said.append(f"{', '.join(f'`{n}`' for n in twice)} has two rows in {listed(root)}, a service and its package: one tool, one row. Keep the "
                    "service row, with the package in its Clues and its version in Version, and remove the package row.")
    context("PostToolUse", "Mario: " + " ".join(said))


def edited(args) -> list:
    """The files of an edit: Claude's `file_path`, or the patch that GitHub Copilot CLI sends as one text."""
    if isinstance(args, str):
        return [f.strip() for f in PATCHED.findall(args)]
    return [str(args.get("file_path") or args.get("path") or "")]


def versions(root: Path) -> str:
    """After an install, an update or a lock file edited: the Version cells of the list follow the lock files, with no
    call to Mario (inventaire.py --versions, local); the next push sends the new versions (decided on 06/12/2026)."""
    out = run(INVENTORY, ["--versions", str(root / listed(root)), str(root)], 20)
    names = [m.group(1) for line in out.splitlines() if (m := CLUE.match(line))]
    if not names:
        return ""
    shown = ", ".join(f"`{n}`" for n in names[:12]) + (f" and {len(names) - 12} more" if len(names) > 12 else "")
    return (f"Mario: the Version column of {listed(root)} now holds the installed version of {shown}. Nothing to do: the next "
            "push sends the new versions to Mario, which then warns about the alerts on these versions.")


def changed(ev: dict):
    tool, args = ev.get("tool_name", ""), ev.get("tool_input") or {}
    command = str(args.get("command", "")) if tool == "Bash" and isinstance(args, dict) else ""
    files = [] if tool == "Bash" else edited(args)
    manifest = any(Path(f).name in MANIFESTS or f.endswith(".pbxproj") for f in files)
    lock = any(Path(f).name in LOCKS for f in files)
    install = bool(INSTALL.search(command))
    update = install or manifest or lock or bool(UPDATE.search(command))
    in_list = any(x in command or any(f.replace("\\", "/").endswith(x) for f in files) for x in LISTS)
    if in_list and not update:
        return list_changed(ev)
    if not update:
        return
    root = root_of(ev)
    if not root:
        return
    said = versions(root)
    if not manifest and not install:
        if said:
            context("PostToolUse", said)
        return
    state_path = session_file(ev)
    state = load(state_path)
    now = clues(root)
    if state.get("root") != str(root):  # the session hook did not run here: what is missing now is not news
        save(state_path, {"root": str(root), "known": sorted(now)})
        if said:
            context("PostToolUse", said)
        return
    new = sorted(now - set(state["known"]) - set(state.get("told", [])))
    if not new:
        if said:
            context("PostToolUse", said)
        return
    state["told"] = sorted(set(state.get("told", [])) | set(new))
    save(state_path, state)
    items = by_tool(new)
    names = ", ".join(items[:12]) + (f" and {len(items) - 12} more" if len(items) > 12 else "")
    context("PostToolUse", f"Mario: new clues of outside tools, not in {listed(root)} yet: {names}. As the Mario section of "
            "AGENTS.md says, add or complete their rows now, one row per tool (a service and its own package of the same name: one service row), never a row for a key (`" + checker(root)
            + f" --check {listed(root)} .` shows what is left). The next push sends them to Mario."
            + (" " + said[len("Mario: "):] if said else ""))


def checker(root: Path) -> str:
    """The survey, as typed from the project: its own copy when the project has one, else the plugin's."""
    new = listed(root) == LISTS[0]
    if (root / ("mario/mario" if new else "MarioTools/inventaire.py")).is_file():
        return "python3 mario/mario scan" if new else "python3 MarioTools/inventaire.py"
    return f'python3 "{INVENTORY}"'


def git_hook_has_mario(cwd: Path) -> bool:
    """The pre-push hook git will run from here (core.hooksPath included), and husky's own file behind it."""
    try:
        r = subprocess.run(["git", "-C", str(cwd), "rev-parse", "--git-path", "hooks/pre-push"], capture_output=True,
                           encoding="utf-8", errors="replace", timeout=10)
    except (OSError, subprocess.SubprocessError):
        return False
    if r.returncode:
        return False
    hook = Path(r.stdout.strip())
    hook = hook if hook.is_absolute() else cwd / hook
    for h in (hook, hook.parent.parent / "pre-push"):  # husky 9: .husky/_/pre-push runs .husky/pre-push
        try:
            if h.is_file() and re.search(r"mario-sync\.py|mario/mario", h.read_text("utf-8", "replace")):
                return True
        except OSError:
            pass
    return False


LEAD = re.compile(r"^\s*(\(\s*)?((\w+=\S*|sudo|env|time|exec|npx|bunx|pnpm( dlx| exec)?|yarn( dlx)?|cd \S+ *(&&|;))\s+)*")


def starts(pattern: re.Pattern, cmd: str) -> bool:
    """The command itself, at the head of one step of the line: not `cat vercel.json`, not a commit message."""
    for step in re.split(r"&&|\|\||;|\||\n", cmd):
        head = LEAD.sub("", step, count=1)
        if pattern.match(head):
            return True
    return False


def ship(ev: dict):
    cmd = str((ev.get("tool_input") or {}).get("command", ""))
    deploy = starts(DEPLOY, cmd) and not TRIAL.search(cmd)
    push = starts(PUSH, cmd)
    if not (deploy or push):
        return
    root = root_of(ev)
    if not root:
        return
    if not own_copy(root):  # set up without its update scripts: the skill finishes it
        return
    if not trusted(root):
        return
    sync = SYNC
    if push and not deploy:  # the git hook already runs the sync at each push: never twice
        if git_hook_has_mario(Path(ev.get("cwd") or root)):
            return
    to_main = bool(push and any(PUSH.match(LEAD.sub("", step, count=1)) and re.search(r"(\s|:|refs/heads/)(main|master)(\s|$)", step)
                                for step in re.split(r"&&|\|\||;|\||\n", cmd)))
    text = run(sync, (["--force"] if to_main else []) + [str(root)], 25)
    if text:
        print(json.dumps({"systemMessage": text}, ensure_ascii=False))


def main():
    for flow in (sys.stdin, sys.stdout):  # Claude Code speaks UTF-8; Python on Windows would not, and an emoji would stop it
        if hasattr(flow, "reconfigure"):
            flow.reconfigure(encoding="utf-8", errors="replace")
    what = sys.argv[1] if len(sys.argv) > 1 else ""
    if what == "trust" and len(sys.argv) > 2:
        return trust(sys.argv[2])
    ev = event()
    try:
        {"session": session, "changed": changed, "ship": ship}.get(what, lambda e: None)(ev)
    except Exception:  # noqa: BLE001  a hook of Mario never stops the work
        pass


if __name__ == "__main__":
    main()
    sys.exit(0)
