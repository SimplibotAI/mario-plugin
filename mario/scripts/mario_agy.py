#!/usr/bin/env python3
"""Mario for Antigravity (agy): the hooks of the Claude Code plugin, through the same mario_hook.py. No AI, no package,
never blocks, never answers a permission question: every path prints one JSON object and ends with exit 0.

    mario_agy.py session   SessionStart: the open alerts of the project, handed to the model as a system message
    mario_agy.py tool      PostToolUse on a command or a file edit: what mario_hook.py says of it (new tools that are not
                           in the list, the list sent at a deploy or a push) is kept for `note`
    mario_agy.py note      PreInvocation: hands the kept notes to the model, once

Antigravity does not speak Claude Code's JSON (camelCase, `toolCall.args.CommandLine`), and its PostToolUse can only
replace a tool's result, not add to it: the note waits in the cache until the model is called again, where a hook may
inject a message. The deploy check runs after the command, not before: an Antigravity PreToolUse hook has to answer
allow, deny or ask, and Mario never touches the permissions of the human.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import unquote

CACHE = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "mario"
SHELL = "run_command"


def event() -> dict:
    try:
        ev = json.loads(sys.stdin.read() or "{}")
    except (OSError, ValueError):
        return {}
    return ev if isinstance(ev, dict) else {}


def folder(ev: dict, args: dict) -> str:
    """Where the agent works: the command's own folder, else the agent's, else the first workspace."""
    spaces = ev.get("workspacePaths")
    for d in [args.get("Cwd"), ev.get("cwd"), *(spaces if isinstance(spaces, list) else [])]:
        d = str(d or "")
        if d.startswith("file://"):  # a URI: `%20` for a space, and on Windows a slash before the drive letter
            d = unquote(d[7:])
            d = d[1:] if re.match(r"/[A-Za-z]:[\\/]", d) else d
        if d.startswith("/") or re.match(r"[A-Za-z]:[\\/]", d):
            return d
    return ""


def claude(ev: dict, tool: str = "", tool_input: dict | None = None, args: dict | None = None) -> dict:
    """The event as Claude Code would send it. One state per conversation tree: a sub-agent shares its parent's."""
    return {"cwd": folder(ev, args or {}), "session_id": str(ev.get("rootConversationId") or ev.get("conversationId") or "none"),
            "tool_name": tool, "tool_input": tool_input or {}}


def ask(what: str, ev: dict) -> str:
    """One hook of mario_hook.py, in this process; the text it has for the model, or ""."""
    sys.dont_write_bytecode = True  # no __pycache__ in the plugin's folder
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import mario_hook
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out):
            getattr(mario_hook, what)(ev)
        said = json.loads(out.getvalue() or "{}")
    except Exception:  # noqa: BLE001  one hook that fails does not silence the next
        return ""
    return str((said.get("hookSpecificOutput") or {}).get("additionalContext") or said.get("systemMessage") or "")


def files(args: dict) -> list:
    """The files an edit names: `Path` today, `TargetFile` and `AbsolutePath` in older tools."""
    return [v for k, v in args.items() if isinstance(v, str) and v and re.search(r"(?i)path|file", k)]


def notes_file(ev: dict) -> Path:
    name = re.sub(r"[^\w-]", "_", str(ev.get("conversationId") or "none"))
    return CACHE / f"session-{name}.notes.json"  # mario_hook.py's tidy() removes the forgotten ones with the session files


def inject(texts: list) -> dict:
    texts = [t for t in texts if t]
    return {"injectSteps": [{"systemMessage": {"systemMessage": "\n".join(texts)}}]} if texts else {}


def session(ev: dict) -> dict:
    if ev.get("rootConversationId") not in (None, "", ev.get("conversationId")):
        return {}  # a sub-agent: its session is not the human's
    return inject([ask("session", claude(ev))])


def tool(ev: dict) -> dict:
    call = ev.get("toolCall") or {}
    name, args = str(call.get("name", "")), call.get("args")
    args = args if isinstance(args, dict) else {}
    if name == SHELL:
        as_bash = claude(ev, "Bash", {"command": str(args.get("CommandLine", ""))}, args)
        texts = [ask("ship", as_bash), ask("changed", as_bash)]
    else:
        texts = [ask("changed", claude(ev, "Edit", {"file_path": f})) for f in files(args)]
    texts = [t for t in texts if t]
    if texts:
        path = notes_file(ev)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:  # one line per note: two tools ending together both land
            f.write("".join(json.dumps(t) + "\n" for t in texts))
    return {}


def note(ev: dict) -> dict:
    path = notes_file(ev)
    mine = path.with_name(f"{path.name}.{os.getpid()}")
    try:
        os.replace(path, mine)  # taken by one hook only, even when two run at once
    except OSError:
        return {}
    texts = []
    try:
        for line in mine.read_text("utf-8").splitlines():
            with contextlib.suppress(ValueError):  # a line cut short by a crash: the others are still told
                text = json.loads(line)
                if isinstance(text, str):
                    texts.append(text)
    finally:
        with contextlib.suppress(OSError):
            mine.unlink()
    return inject(texts)


def main():
    what = sys.argv[1] if len(sys.argv) > 1 else ""
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")  # Python on Windows would read the accents of a path wrong
    answer = {}
    try:
        answer = {"session": session, "tool": tool, "note": note}.get(what, lambda e: {})(event())
    except Exception:  # noqa: BLE001  a hook of Mario never stops the work
        pass
    with contextlib.suppress(Exception):  # plain ASCII: an accent never fails on a terminal that is not UTF-8
        print(json.dumps(answer))


if __name__ == "__main__":
    main()
    sys.exit(0)
