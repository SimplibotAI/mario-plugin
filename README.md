<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-mario-white.svg">
    <img src="assets/logo-mario-black.svg" alt="Mario logo" width="96" height="96">
  </picture>
</p>

<h1 align="center">Mario Radar</h1>

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-simplibotai-mario-plugin-069479ce/badge.svg)](https://www.tensorblock.co/mcp/servers/github-simplibotai-mario-plugin-069479ce)

<p align="center">
  <b>Your project runs on hundreds of services. Any of them can have a breach.<br>
  Mario warns you first. Your agent does the rest.<br>
  Built for agents: nothing to follow, nothing to maintain.</b>
</p>

<p align="center"><sub>Official release: December 14, 2026 · Last updated: December 21, 2026</sub></p>

<p align="center">
  <a href="https://marioradar.com">marioradar.com</a> ·
  <a href="https://marioradar.com/how-it-works">How it works</a> ·
  <a href="https://marioradar.com/docs">Docs</a> ·
  <a href="https://marioradar.com/pricing">Pricing</a>
</p>

<p align="center">
  <a href="https://marioradar.com/radar/b-efea560f5cde"><img src="https://marioradar.com/radar/b-efea560f5cde.svg" alt="Mario Radar: this repository is watched by Mario Radar"></a>
  <a href="https://mcptry.com/servers/com.marioradar/mario-radar"><img src="https://mcptry.com/badge/com.marioradar/mario-radar" alt="mcptry: live status and score of the Mario Radar MCP server"></a>
  <a href="https://glama.ai/mcp/connectors/com.marioradar/mario-radar"><img src="https://glama.ai/mcp/connectors/com.marioradar/mario-radar/badges/score.svg" alt="Glama: the Mario Radar MCP connector is rated A" height="20"></a>
  <a href="https://developer.mozilla.org/en-US/observatory/analyze?host=marioradar.com"><img src="https://img.shields.io/mozilla-observatory/grade/marioradar.com?label=Mozilla%20Observatory" alt="Mozilla Observatory: live security grade of marioradar.com"></a>
  <a href="https://isitagentready.com"><img src="https://img.shields.io/badge/Cloudflare%20Agent%20Readiness-level%204%20of%205-brightgreen" alt="Cloudflare Agent Readiness of marioradar.com: level 4 of 5, measured on December 14, 2026"></a>
</p>

<p align="center">
  <a href="https://github.com/SimplibotAI/mario-plugin/stargazers"><img src="https://img.shields.io/github/stars/SimplibotAI/mario-plugin?style=social" alt="GitHub stars of mario-plugin"></a>
  <img src="https://img.shields.io/badge/works%20with-Claude%20Code%20%C2%B7%20OpenCode%20%C2%B7%20Antigravity%20%C2%B7%20Copilot%20CLI-555" alt="Works with Claude Code, OpenCode, Antigravity and GitHub Copilot CLI">
</p>

https://github.com/user-attachments/assets/5525881c-26fd-4822-8318-b3c92cd58e15

<p align="center">See Mario Radar in 47 seconds, with sound.</p>

<details>
<summary>Video transcript</summary>

> Today, thanks to AI, millions of apps are launching all over the world, and their security often comes down to a
> single prompt. Meanwhile, AI keeps getting better at hacking software: nothing is unbreakable anymore.
> One project means more than a hundred different dependencies, and if just one of them has a flaw, everything falls.
> What matters most isn't having the perfect product, it's being fast, and closing the breach the moment it's reported.
> With Mario Radar, you give your agent one single link: your project is added, and all its dependencies are monitored.
> The moment a flaw appears, your agent is alerted, and can fix it in minutes.

</details>

## Install

**Claude Code**, inside a session:

```
/plugin marketplace add SimplibotAI/mario-plugin
/plugin install mario@mario
```

<details>
<summary><b>OpenCode, Antigravity, GitHub Copilot CLI</b></summary>

**OpenCode 2**, in a terminal:

```
opencode plugin add 'github:SimplibotAI/mario-plugin#main::path:mario'
```

**OpenCode 1**: download this repository, then add the path of the file to your `opencode.json`:

```json
{ "plugin": ["file:///path/to/mario-plugin/mario/opencode/index.js"] }
```

**Antigravity**: download this repository, then in a terminal:

```
agy plugin install /path/to/mario-plugin/mario
```

**GitHub Copilot CLI**, in a terminal:

```bash
copilot plugin marketplace add SimplibotAI/mario-plugin
copilot plugin install mario@mario
```

</details>

**Any other agent**, in a terminal, in your project's folder. This adds the skill alone, without the plugin's automatic part:

```bash
npx skills add SimplibotAI/mario-plugin
```

Then ask your agent: **"Check my project with Mario"**. It lists the tools of your project, shows you the list, and asks for
your OK before it sends anything. Until you do this, the plugin stays silent.

You need Python 3.9 or later (already on most Macs and Linux machines; not tested on Windows yet), and a Mario account. The first time, your agent
walks you through it.

---

## What Mario Radar is

**Mario Radar** is a **security radar built for agents**, made by [Simplibot](https://simplibot.fr). It sends breach and
vulnerability alerts for the services and packages your project depends on, with what to do. When a tool or an online service your app depends on has a
vulnerability or gets breached (a payment service, a database, a host, an npm package...), it warns you, or the agent
you code with, and says what to do: the key to rotate, the version to install.

It starts **from your code**, not from a checklist you fill in by hand. One line connects a project.

| Without Mario Radar | With Mario Radar |
|---|---|
| You hear about the breach by chance, often too late | You are warned as soon as serious sources confirm it |
| You search whether your project is affected | It already knows which of your projects use the tool, and where |
| You decode a technical security advisory | A clear alert: what happened, how serious it is, what to do |
| You follow release notes, status pages and advisories | The radar reads them; your agent acts |
| You fix it by hand | Your agent revokes the key, updates, redeploys |

## How it works

1. **Give one line to your agent**: `Check my project: https://marioradar.com/start`
2. **Your agent takes the inventory**: packages, environment variable names, hosting, the APIs it calls. It sends Mario
   **a list of names. Never a value, never a line of code.**
3. **Mario watches** more than **33,000 sources** every hour (status pages, GitHub security advisories, vulnerability
   databases, official accounts, vendor blogs) for more than **14,000 services** (figures shown on marioradar.com,
   December 2026).
4. **Seven agents** handle every piece of news: one reads the sources, one adds the signals (exploited or not, public
   proof), one rates the severity, one finds the affected projects, one writes the alert, one reviews it, one sends it.
5. **You are warned** by email, or on Discord, Slack, Telegram and other channels your agent connects. Your agent can
   then apply the fix itself.

**Free beta**: 2 projects, 100 tools per project, email alerts for serious issues, API and skill. No credit card.
[Start free](https://marioradar.com/start).

## Why Mario Radar, next to a package scanner

| | Package scanners (Dependabot, Snyk) | Mario Radar |
|---|---|---|
| A package in your lock file has a known flaw | Yes | Yes |
| A service you call (payment, database, host, email API) is breached | No | Yes, from status pages, vendor advisories and breach news |
| What it tells you | The version to install | The version to install and the key to rotate |
| Who applies the fix | You, through a pull request | Your agent, when you ask |

Mario Radar works alongside a package scanner, not instead of it.

## The plugin

This repository is the Mario Radar plugin, open source under the MIT licence. It keeps Mario present while you code: a new dependency or a new version is
watched without you thinking of it.

### What it does

| Feature | What happens | Where it comes from |
|---|---|---|
| **Connect a project** | Ask your agent "Check my project with Mario". It lists the tools of your project, shows you the list and waits for your OK before sending anything | the skill (`mario/skills/mario/SKILL.md`) and `mario connect` |
| **Alerts when you start** | At the start of a session, your agent tells you the alerts still open on your project | hook `session` |
| **New tool spotted** | When your agent edits a dependency file or installs a package, it is reminded to add the new tool to your list (local check, nothing sent) | hook `changed` |
| **Sync before a deploy** | Before a deploy (or a push) started by your agent, the list is sent to Mario so the new tools are watched | hook `ship` |
| **Mario's tools in Claude Code** | Your agent reads your alerts, records what it did about them, sets where they arrive and, after your yes, turns on the project's README badge, through nine short MCP tools. Your key never passes through the agent | MCP server `marioradar` |
| **Fix the alerts** | Ask "Handle my Mario alerts": your agent checks each alert against your code, then fixes what needs it | the skill |
| **Was I hit?** | `mario exposed <alert>` looks for proof that a trapped package or a hacked vendor reached this machine (lock files, git history, installed packages, caches), and names the keys to rotate. Read only: it never runs the project's code nor opens a secret | `mario/scripts/mario-exposed.py` |
| **Pull request check** | A GitHub Action fails a pull request that adds or changes a package hit by an open Mario alert, or whose new version has a known flaw ([OSV.dev](https://osv.dev)). Booby-trapped packages always fail. One comment, kept up to date. New: not tried on GitHub yet | `action.yml`, `mario/scripts/mario-pr.py` |

The hooks and scripts call no model of their own, and none of them can block your work: if Mario does not answer, everything goes on.

### What is in this repository

| Path | What it is |
|---|---|
| `.claude-plugin/marketplace.json` | Lets Claude Code install the plugin from this repository |
| `mario/.claude-plugin/plugin.json`, `mario/.antigravity-plugin/plugin.json`, `mario/package.json`, `mario/plugin.json` | The plugin's description for Claude Code, Antigravity, OpenCode and GitHub Copilot CLI (`plugin.json` follows the Agent Plugins format) |
| `mario/hooks/hooks.json`, `mario/hooks.json`, `mario/com.github.copilot/hooks/hooks.json` | The three moments the plugin acts (session start, after an edit, before a deploy), for Claude Code, Antigravity and GitHub Copilot CLI |
| `mario/skills/mario/SKILL.md` | The skill: tells your agent how to use Mario. It reads the current procedure online at marioradar.com |
| `mario/.mcp.json`, `mario/mcp.json`, `mario/scripts/mario-mcp.py` | The MCP server the plugin starts in Claude Code and in GitHub Copilot CLI (https://marioradar.com/docs#mcp-server) |
| `mario/scripts/mario_hook.py` | The hooks for Claude Code and GitHub Copilot CLI |
| `mario/scripts/mario_agy.py` | The same hooks, in the shape Antigravity expects |
| `mario/opencode/index.js` | The same hooks for OpenCode 1 and 2 |
| `mario/scripts/inventaire.py` | The survey: finds the outside tools of a project (packages, environment variable names, hosting, APIs) |
| `mario/scripts/mario-sync.py` | Keeps your list (`mario/tools.md`) and your Mario account in step |
| `mario/scripts/mario-exposed.py` | "Was I hit?" (see above) |
| `mario/scripts/mario-pr.py`, `action.yml` | The pull request check and its GitHub Action |
| `assets/` | The Mario logo |

Every script is plain Python 3.9 or later, with no package to install. The plugin always runs its own copies of these
scripts, never a script found in the folder you opened. Licence: MIT (`LICENSE`).

It works with **Claude Code**, **OpenCode** (versions 1 and 2) and **Antigravity** (Google's coding tool, the `agy` command) and **GitHub Copilot CLI** (the `copilot` command).

## What happens next

You keep working as usual. The plugin acts at three moments, by itself:

| When | What it does | Example |
|---|---|---|
| You start a session | Your agent tells you the alerts still open, once a day at most | "Mario: 1 open alert on Sentry" |
| Your agent adds a tool | It is reminded to write that tool on your Mario list | You add Stripe, a Stripe line appears in the list |
| Your agent deploys | The list is sent to Mario first, so the new tools are watched | Stripe is now watched |

To fix an alert, ask: **"Handle my Mario alerts"**. Your agent does not start fixing things unless you ask.

## Good to know

- **The list** is a file you can read in your project: `mario/tools.md` (`MarioTools/MarioDependence.md` in a project
  connected before 07/12/2026: it stays where it is).
- **Privacy**: it sends the names of tools, never a password, a key or the content of your code.
- **It never blocks you**: if Mario does not answer, your work goes on.
- **In Antigravity**, the list is sent right after the deploy command instead of just before, and the reminder about a
  new tool reaches your agent at its next step. Antigravity gives a plugin no other way that cannot block your work.
- **Cost**: about 130 tokens more per session (a token is a piece of a word, the unit models are billed in), and up to 250
  more on the first session of a day with alerts. In a project that does not use Mario, your agent only reads the short
  description of the plugin's skill; nothing else runs.

## FAQ

### What is Mario Radar?

A security radar built for agents: it warns you, or your coding agent, when a service, tool or package your project depends on has a vulnerability or a breach, and says what to do (the key to rotate, the version to install).

### Who makes Mario Radar?

[Simplibot](https://simplibot.fr), a software company based in Paris, France.

### Which coding agents does it work with?

Any agent can connect a project with one line: `Check my project: https://marioradar.com/start`. This plugin adds the automatic part (alerts at session start, new tools, sync before a deploy) for Claude Code, OpenCode 1 and 2, Antigravity and GitHub Copilot CLI.

### Does it send my code or my secrets?

No. It sends a list of tool names (packages, environment variable names, hosting, APIs). Never a value, never a key, never a line of code.

### Is it free?

Yes, during the beta: 2 projects, 100 tools per project, email alerts for serious issues, API and skill. No credit card. Prices: https://marioradar.com/pricing

### How is it different from Dependabot or Snyk?

They watch the packages in your lock files. Mario Radar also watches the services you call (payment, database, hosting, email APIs) by reading their status pages, security advisories and vendor blogs, knows which of your projects use each one, and tells your agent which key to rotate. It is made for agents. Use both.

### Does it fix things on its own?

No. Your agent fixes an alert only when you ask: "Handle my Mario alerts".

### Does it work on Windows?

It needs Python 3.9 or later. It is tested on macOS and Linux, not on Windows yet.

### Is there an MCP server?

Yes. The plugin starts it in Claude Code and GitHub Copilot CLI. Details: https://marioradar.com/docs#mcp-server

### Is it open source?

The plugin in this repository is open source (MIT). The alert service runs at https://marioradar.com.

## Report a problem or share an idea

Every message is read by Ilias, who builds Mario Radar, and answered by email. Two ways:

- **Ask your agent**: "Send Mario a ticket about this problem, with nothing confidential". It shows you the text first,
  then sends it with your Mario key.
- **By hand**: open [Contact us](https://marioradar.com/dashboard#/contact) in your dashboard (left menu, under **Account
  and plan**). Pick a problem, an opinion or an idea, write your message, add up to 5 files, then **Send to Mario**.

No account yet? Write to contact@marioradar.com. Never send a key, a password or customer data: hide them on your
screenshots. Details: https://marioradar.com/docs#contact-us

## Remove it

Claude Code: `/plugin uninstall mario@mario`. OpenCode 2: `opencode plugin remove
'github:SimplibotAI/mario-plugin#main::path:mario'`. OpenCode 1: delete the line you added. Antigravity: `agy plugin uninstall mario`. GitHub Copilot CLI: `copilot plugin uninstall mario`.

More: https://marioradar.com
