---
name: mario
description: Connects a project to Mario, the security watch for the tools it depends on. Lists every outside tool of the project (online services, platforms, packages), writes them in MarioTools/MarioDependence.md, creates the project in the human's Mario account and links each tool, then checks each alert against the project, fixes what the human agrees to, and ticks the alert sheets in Mario. Use it when someone says "check my project with Mario", "vérifie mon projet avec Mario", "connect my project to Mario", "did one of my tools get hacked", "handle my Mario alerts", or pastes a mario.simplibot.fr link or a Mario alert sheet.
---

# Mario

Mario watches the outside tools a project depends on (online services, platforms, packages) and warns when one of
them has a vulnerability, a breach or an outage, with the steps to take. Its procedure changes often, so the current
one is online. **Read it whole first, then follow it exactly**, including its stops for the human's OK:

```bash
curl -fsSL https://mario.simplibot.fr/skill.md
```

It covers the first connection, the update of a project already connected (`MarioTools/MarioDependence.md` exists),
and the alerts. When you cannot reach it, say so in one line and stop: never improvise the procedure.

This plugin already does three things by itself, so skip what the procedure says about them:
- it is installed: do not offer to install the skill (step 7);
- at the start of each session, it tells you the alerts still open (one call to Mario at most every 4 hours);
- while you work, it names the new tools that are not in the list yet (when a dependency file changes or a package
  is installed), and before a deploy you start, it runs `MarioTools/mario-sync.py`.
The git hook, the CI job and the deploy scripts of step 5f are still needed: they run when you are not there.
