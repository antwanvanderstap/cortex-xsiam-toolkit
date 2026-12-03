# Gemini context for this repository

The instructions live in `AGENTS.md`, shared by every coding agent. They are
imported here so there is one copy to maintain.

@./AGENTS.md

## Gemini specifics

- For "which tool does this, and what can it change?", delegate to the
  `toolkit_atlas` subagent (`.gemini/agents/toolkit_atlas.md`), or read
  `docs/atlas.yaml` yourself with `read_file`.
- `/atlas <task>` asks the same question as a slash command.
- Shell commands that reach a tenant need the user's confirmation. Do not ask
  the user to switch on auto-approval for this repository.
