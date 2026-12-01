# Mario for Claude Code

Mario watches the outside tools of your project (APIs, SDKs, hosts) and tells you when one of them has a security issue.

## Install

```
/plugin marketplace add SimplibotAI/mario-plugin
/plugin install mario@mario
```

Then ask Claude: "Check my project with Mario".

## What it does

- At the start of a session, Claude tells you the open alerts of the project (one call to Mario at most every 4 hours).
- When Claude adds a dependency, it is reminded to put the new tool on the project's Mario list.
- Before Claude deploys, the list is sent to Mario.

The hooks never block your work and read tool names only, never a secret value.

More: https://mario.simplibot.fr
