---
name: mario
description: Mario, the security watch of the outside tools of a project (services, SDKs, hosts). Connects the project, lists its tools, checks Mario alerts against the code and fixes them. Use for "check my project with Mario", "vérifie mon projet avec Mario", "handle my Mario alerts", "did one of my tools get hacked", or a marioradar.com link.
---

# Mario

Mario watches the outside tools a project depends on (online services, platforms, packages) and warns when one of
them has a vulnerability, a breach or an outage, with the steps to take. Its procedure changes often, so the current
one is online. **Read it whole first, then follow it exactly**, including its stops for the human's OK:

```bash
curl -fsSL https://marioradar.com/skill.md
```

It covers the first connection, the update of a project already connected (`MarioTools/MarioDependence.md` exists),
and the alerts. When you cannot reach it, say so in one line and stop: never improvise the procedure.

This plugin already does three things by itself, so skip what the procedure says about them:
- it is installed: do not offer to install the skill (step 8);
- at the start of each session, it tells you the alerts still open (one call to Mario at most every 4 hours);
- while you work, it names the new tools that are not in the list yet (when a dependency file changes or a package
  is installed); after an install, an update or a lock file changed, it writes the installed versions in the
  Version column of the list by itself (the next push sends them to Mario); and before a deploy you start, it runs `MarioTools/mario-sync.py`.
The git hook, the CI job and the deploy scripts of step 7c are still offered (each one only if the human chooses it): they run when you are not there.
