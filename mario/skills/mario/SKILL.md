---
name: mario
description: Mario, the security watch of the outside tools of a project (services, SDKs, hosts). Connects the project, lists its tools, checks Mario alerts against the code and fixes them. Use for "check my project with Mario", "vérifie mon projet avec Mario", "handle my Mario alerts", "did one of my tools get hacked", "was I hit by this hack", "ai-je été touché", or a marioradar.com link.
---

# Mario

_Official release: December 14, 2026 · Last updated: December 21, 2026_

Mario watches the outside tools a project depends on (online services, platforms, packages) and warns when one of
them has a vulnerability, a breach or an outage, with the steps to take. Mario is built for agents: your human
follows nothing; you keep the list, read the alerts and apply the fixes they agree to. Its procedure changes often, so the current
one is online. **Read it whole first, then follow it exactly**, including its stops for the human's OK:

```bash
curl -fsSL https://marioradar.com/skill.md
```

It covers the first connection, the update of a project already connected (`mario/tools.md` exists, or `MarioTools/MarioDependence.md` before 07/12/2026),
and the alerts. When you cannot reach it, say so in one line and stop: never improvise the procedure.

First look at how you got this skill. If `../../scripts/mario_hook.py`, counted from the folder of this file, does not
exist, the skill was installed alone (`npx skills add`): none of what follows runs by itself. Then follow the whole
procedure, and do not tell your human that Mario acts on its own.

Installed as the plugin, it already does three things by itself, so skip what the procedure says about them:
- it is installed: do not offer to install the skill (step 8);
- at the start of each session, it tells you the alerts still open (one call to Mario at most every 4 hours). For a
  trapped package it has already answered "was this project hit?" (history of the lock files, installed packages,
  caches) and gives the verdict on the alert's line; `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/mario-exposed.py" <sheet id>`
  prints the proof and the keys to rotate when no `mario` command is installed;
- while you work, it names the new tools that are not in the list yet (when a dependency file changes or a package
  is installed); after an install, an update or a lock file changed, it writes the installed versions in the
  Version column of the list by itself (the next push sends them to Mario); and before a deploy you start, it runs Mario's sync (`mario sync`).
The git hook, the CI job and the deploy scripts of step 7c are still offered (each one only if the human chooses it): they run when you are not there.
