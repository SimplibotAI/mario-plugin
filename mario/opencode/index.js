// Mario for OpenCode: the three hooks of the Claude Code plugin, through the same scripts/mario_hook.py (no AI, never
// blocks). One file for both plugin APIs: `setup` for OpenCode 2, `server` for OpenCode 1 (1.18.29 and later).
// No package to install: node only. It does nothing in a project that is not connected to Mario.
import { execFile } from "node:child_process"
import { existsSync, readFileSync } from "node:fs"
import { basename, dirname, join } from "node:path"
import { fileURLToPath } from "node:url"

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)))
const SKILL = join(ROOT, "skills", "mario", "SKILL.md")
// today's place of the list, and the one of a project connected before 07/12/2026
const LISTS = [join("mario", "tools.md"), join("MarioTools", "MarioDependence.md")]
const PYTHON = process.platform === "win32" ? "python" : "python3"
const EDITS = new Set(["edit", "write", "patch", "apply_patch", "multiedit"])

/** Mario's list here or up to 4 levels above, as mario_hook.py looks for it. */
function connected(dir) {
  for (let i = 0, d = dir; i < 5 && d; i++, d = dirname(d)) if (LISTS.some((l) => existsSync(join(d, l)))) return true
  return false
}

/** Runs one hook with the JSON Claude Code would send; gives back its answer, or "" (a failure is silent). */
function hook(what, event, timeout) {
  if (!event.cwd || !connected(event.cwd)) return Promise.resolve("")
  return new Promise((resolve) => {
    try {
      const child = execFile(PYTHON, [join(ROOT, "scripts", "mario_hook.py"), what], { timeout, cwd: event.cwd }, (_, stdout) => {
        try {
          const out = JSON.parse(stdout)
          resolve(out.hookSpecificOutput?.additionalContext ?? out.systemMessage ?? "")
        } catch {
          resolve("")
        }
      })
      child.on("error", () => resolve(""))
      child.stdin.on("error", () => {})
      child.stdin.end(JSON.stringify(event))
    } catch {
      resolve("")
    }
  })
}

const alerts = (cwd, session_id) => hook("session", { cwd, session_id }, 60_000)

/** The files an edit touches: the edit tools name one, a patch names several in its text. */
function files(args) {
  const one = args?.path ?? args?.filePath
  if (typeof one === "string") return [one]
  const patch = args?.patchText ?? args?.patch ?? args?.input
  return typeof patch === "string" ? [...patch.matchAll(/^\*\*\* (?:Add|Update|Delete) File: (.+)$|^\+\+\+ b\/(.+)$/gm)].map((m) => m[1] ?? m[2]) : []
}

/** The human talks to Mario: weak models see the skill in their list and do not load it. Not for every "Mario" of a game. */
const ASKED = /mario\.simplibot\.fr|\b(avec|with|par|by) mario\b|\bmario(['’]s)? alerts?\b|\balertes? (de )?mario\b/i
const USE_SKILL = "If this is about Mario, the security watch of the project's tools: load the `mario` skill first and follow it."
const asksMario = (text, cwd) => ASKED.test(text) || (/\bmario\b/i.test(text) && connected(cwd))

/** What goes with the human's message: the skill when they ask Mario, else the open alerts on the first message. */
async function noteFor(cwd, sessionID, text, first) {
  const open = first ? await alerts(cwd, sessionID) : "" // always on the first one: it also notes what the list lacks now
  return asksMario(text, cwd) ? USE_SKILL : open
}

const isShell = (tool) => tool === "shell" || tool === "bash"

/** After a tool: names the outside tools that are not on the list yet. */
async function changed(cwd, session_id, tool, args) {
  if (isShell(tool))
    return hook("changed", { cwd, session_id, tool_name: "Bash", tool_input: { command: String(args?.command ?? "") } }, 30_000)
  if (!EDITS.has(tool)) return ""
  const texts = []
  const names = new Map(files(args).map((f) => [basename(f), f])) // one check per file name
  for (const file_path of names.values())
    texts.push(await hook("changed", { cwd, session_id, tool_name: "Edit", tool_input: { file_path } }, 30_000))
  return texts.filter(Boolean).join("\n")
}

/** Before a shell command: a deploy sends the list. Mario's answer is added to the command's result. */
const ship = (cwd, session_id, args) =>
  hook("ship", { cwd, session_id, tool_name: "Bash", tool_input: { command: String(args?.command ?? "") } }, 30_000)

const folder = (args, fallback) => (typeof args?.workdir === "string" && args.workdir.startsWith("/") ? args.workdir : fallback)

/** Small maps that never grow: a server can stay open for weeks. */
function remember(map, key, value) {
  map.set(key, value)
  if (map.size > 200) map.delete(map.keys().next().value)
}

// OpenCode 2
async function setup(ctx) {
  const started = new Map()
  const shipped = new Map()
  const home = ctx.location.directory
  const places = new Map()
  const notes = new Map()
  async function place(sessionID) {
    if (places.has(sessionID)) return places.get(sessionID)
    let p = { directory: home, child: false }
    try {
      const s = await ctx.session.get({ sessionID })
      p = { directory: s.location?.directory ?? home, child: Boolean(s.parentID) }
    } catch {}
    remember(places, sessionID, p)
    return p
  }

  await ctx.session.hook("prompt", async (event) => {
    const first = !started.has(event.sessionID)
    remember(started, event.sessionID, true)
    const { directory, child } = await place(event.sessionID)
    if (child) return // a sub-agent: its session is not the human's
    const text = await noteFor(directory, event.sessionID, event.prompt.text ?? "", first)
    if (text) remember(notes, event.sessionID, new Map(notes.get(event.sessionID)).set(event.messageID, text))
  })

  // The note rides with that message in what the model reads (never stored, never shown as the human's words). Always on
  // the same message, so the provider's cache stays valid. Tried on the free Nemotron: alerts passed on 6 times of 6, against
  // 3 of 9 when the note came as a message of its own.
  await ctx.session.hook("context", (event) => {
    const mine = notes.get(event.sessionID)
    if (!mine) return
    event.messages.forEach((m, i) => {
      const text = mine.get(m.id)
      if (text) event.messages[i] = { ...m, content: [...m.content, { type: "text", text: "\n\n" + text }] }
    })
  })

  await ctx.tool.hook("execute.before", async (event) => {
    if (!isShell(event.tool)) return
    const { directory } = await place(event.sessionID)
    const text = await ship(folder(event.input, directory), event.sessionID, event.input)
    if (text) remember(shipped, event.id, text)
  })

  await ctx.tool.hook("execute.after", async (event) => {
    if (event.status !== "completed" || !(isShell(event.tool) || EDITS.has(event.tool))) return
    const { directory } = await place(event.sessionID)
    const text = [shipped.get(event.id), await changed(folder(event.input, directory), event.sessionID, event.tool, event.input)]
      .filter(Boolean).join("\n")
    shipped.delete(event.id)
    if (!text) return
    const content = event.result.content
    const parts = typeof content === "string" ? [{ type: "text", text: content }] : [...(content ?? [])]
    event.result = { ...event.result, content: [...parts, { type: "text", text: "\n" + text }] }
  })

  await ctx.skill.transform((editor) => {
    if (editor.get("mario")) return // the project or the human already has it
    const raw = readFileSync(SKILL, "utf8")
    const [, head, body] = raw.match(/^---\n([\s\S]*?)\n---\n([\s\S]*)$/) ?? [, "", raw]
    const description = head.match(/^description:\s*(.+)$/m)?.[1] ?? ""
    editor.add({ id: "mario", name: "mario", description, path: SKILL, content: body.trim() })
  })
}

// OpenCode 1
async function server({ client, directory }) {
  const started = new Map()
  const shipped = new Map()
  return {
    config: async (config) => {
      const dir = join(ROOT, "skills")
      config.skills = { ...config.skills, paths: [...(config.skills?.paths ?? []), dir] }
    },
    "chat.message": async (input, output) => {
      const first = !started.has(input.sessionID)
      remember(started, input.sessionID, true)
      const session = await client.session.get({ path: { id: input.sessionID } }).catch(() => null)
      if (session?.data?.parentID) return
      const said = output.parts.filter((p) => p.type === "text").map((p) => p.text).join("\n")
      const text = await noteFor(session?.data?.directory ?? directory, input.sessionID, said, first)
      if (text)
        output.parts.push({ id: "prt_" + Date.now().toString(16) + "mario", sessionID: input.sessionID, messageID: output.message.id, type: "text", text, synthetic: true })
    },
    "tool.execute.before": async (input, output) => {
      if (!isShell(input.tool)) return
      const text = await ship(folder(output.args, directory), input.sessionID, output.args)
      if (text) remember(shipped, input.callID, text)
    },
    "tool.execute.after": async (input, output) => {
      const text = [shipped.get(input.callID), await changed(folder(input.args, directory), input.sessionID, input.tool, input.args)]
        .filter(Boolean).join("\n")
      shipped.delete(input.callID)
      if (text && typeof output.output === "string") output.output += "\n" + text
    },
  }
}

export default { id: "mario", setup, server }
