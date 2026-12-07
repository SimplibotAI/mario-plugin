# Mario for your coding AI

Your project depends on outside tools: payment services, databases, hosts, packages. When one of them has a security
problem, you need to know. Mario watches them for you, and this plugin brings its alerts into the AI you code with.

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
