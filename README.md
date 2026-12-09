<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-mario-white.svg">
    <img src="assets/logo-mario-black.svg" alt="Mario logo" width="96" height="96">
  </picture>
</p>

<h1 align="center">Mario Radar</h1>

<p align="center">
  <b>Your project runs on hundreds of services. Any of them can have a breach.<br>
  Mario warns you first. Your agent does the rest.</b>
</p>

<p align="center">
  <a href="https://marioradar.com">marioradar.com</a> ·
  <a href="https://marioradar.com/comment-ca-marche">How it works</a> ·
  <a href="https://marioradar.com/docs">Docs</a> ·
  <a href="https://marioradar.com/prix">Pricing</a>
</p>

---

## What Mario is

Mario is a **security radar for projects built with AI**. When a tool or an online service your app depends on has a
vulnerability or gets breached (a payment service, a database, a host, an npm package...), Mario warns you, or the AI
you code with, and says what to do: the key to rotate, the version to install.

It starts **from your code**, not from a checklist you fill in by hand. One line connects a project.

| Without Mario | With Mario |
|---|---|
| You hear about the breach by chance, often too late | You are warned as soon as serious sources confirm it |
| You search whether your project is affected | Mario already knows which of your projects use the tool, and where |
| You decode a technical security advisory | A clear alert: what happened, how serious it is, what to do |
| You fix it by hand | Your AI agent revokes the key, updates, redeploys |

## How it works

1. **Give one line to your agent**: `Check my project: https://marioradar.com/start`
2. **Your agent takes the inventory**: packages, environment variable names, hosting, the APIs it calls. It sends Mario
   **a list of names. Never a value, never a line of code.**
3. **Mario watches** more than **33,000 sources** every hour (status pages, GitHub security advisories, vulnerability
   databases, official accounts, vendor blogs) for more than **14,000 services** (figures shown on marioradar.com,
   December 2026).
4. **Seven AI agents** handle every piece of news: one reads the sources, one adds the signals (exploited or not, public
   proof), one rates the severity, one finds the affected projects, one writes the alert, one reviews it, one sends it.
5. **You are warned** by email, or on Discord, Slack, Telegram and other channels your agent connects. Your agent can
   then apply the fix itself.

**Free beta**: 2 projects, 100 tools per project, email alerts for serious issues, API and skill. No credit card.
[Start free](https://marioradar.com/start).

## The plugin

This repository is the Mario plugin. It keeps Mario present while you code: a new dependency or a new version is
watched without you thinking of it.

It works with **Claude Code**, **OpenCode** (versions 1 and 2) and **Antigravity** (Google's coding tool, the `agy` command) and **GitHub Copilot CLI** (the `copilot` command).

## Before you start

You need Python 3.9 or later (already on most Macs and Linux machines; not tested on Windows yet), and a Mario account. The first time, your AI
walks you through it.

## Install

**Claude Code**, inside a session:

```
/plugin marketplace add SimplibotAI/mario-plugin
/plugin install mario@mario
```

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

GitHub Copilot CLI, from a copy of this repository (keep the folder, Copilot reads the plugin from it):

```bash
copilot plugin marketplace add /path/to/mario-plugin
copilot plugin install mario@mario
```

Then ask your AI: **"Check my project with Mario"**. It lists the tools of your project, shows you the list, and asks for
your OK before it sends anything. Until you do this, the plugin stays silent.

## What happens next

You keep working as usual. The plugin acts at three moments, by itself:

| When | What it does | Example |
|---|---|---|
| You start a session | Your AI tells you the alerts still open, once a day at most | "Mario: 1 open alert on Sentry" |
| Your AI adds a tool | It is reminded to write that tool on your Mario list | You add Stripe, a Stripe line appears in the list |
| Your AI deploys | The list is sent to Mario first, so the new tools are watched | Stripe is now watched |

To fix an alert, ask: **"Handle my Mario alerts"**. Your AI does not start fixing things unless you ask.

## Good to know

- **The list** is a file you can read in your project: `mario/tools.md` (`MarioTools/MarioDependence.md` in a project
  connected before 07/12/2026: it stays where it is).
- **Privacy**: it sends the names of tools, never a password, a key or the content of your code.
- **It never blocks you**: if Mario does not answer, your work goes on.
- **In Antigravity**, the list is sent right after the deploy command instead of just before, and the reminder about a
  new tool reaches your AI at its next step. Antigravity gives a plugin no other way that cannot block your work.
- **Cost**: about 130 tokens more per session (a token is a piece of a word, the unit AIs are billed in), and up to 250
  more on the first session of a day with alerts. In a project that does not use Mario, your AI only reads the short
  description of the plugin's skill; nothing else runs.

## Remove it

Claude Code: `/plugin uninstall mario@mario`. OpenCode 2: `opencode plugin remove
'github:SimplibotAI/mario-plugin#main::path:mario'`. OpenCode 1: delete the line you added. Antigravity: `agy plugin uninstall mario`. GitHub Copilot CLI: `copilot plugin uninstall mario`.

More: https://marioradar.com
