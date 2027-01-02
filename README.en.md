# agentic-vault: short guide in English

agentic-vault turns an Obsidian vault, which is a folder of Markdown notes, into a memory that **Claude Code, Codex
and Antigravity** share. When you finish a piece of work, the assistant writes the decisions and the next steps into
notes. A new conversation starts with that handoff.

**Korean only:** the command texts, the note templates, the rules, the messages of the checks and the full manual,
[README.md](README.md), are written in Korean; this page is a summary. You can work in English. Say so when you make
the vault: "I read and write English. Write all notes in English." In one trial the notes and `CLAUDE.md` came out in
English, except for a few labels that the plugin reads (leave those). Unless you ask, expect Korean notes. The setting
`language` in `00-meta/vault-config.json` (`ko` or `en`) changes only the section titles of `/vault-day`.

## Is it for you?

It is useful if you work with an assistant over many sessions, if more than one of the three programs
should use the same notes, or if you want to read and correct what is remembered.

You do not need it if you work alone, use only Claude Code, have short projects and nobody wants to read the notes.
The memory that is built into Claude Code is enough for that. You may leave it on when you use a vault, too. If the
two differ, follow the vault. Compared with seven written rules in a vault of 448 notes, the plugin did not give
more right answers, and it cost more ([numbers, in Korean](docs/rules-comparison.md)).

## What you need

- Python 3.10 or newer. No Python packages are installed.
- On Windows also Git Bash, because the hooks run in it.
- Obsidian is optional. Git is needed only for the history and for the check before a commit.

## Install

### Claude Code

Type these two lines into the input box of Claude Code. The number behind `#` pins the version.

```text
/plugin marketplace add Technoetic/agentic-vault#v0.95.1
/plugin install agentic-vault@agentic-vault
```

In a terminal, `claude plugin marketplace add Technoetic/agentic-vault#v0.95.1` and
`claude plugin install agentic-vault@agentic-vault` do the same. Then restart Claude Code. Version 2.1.295 or newer
is recommended.

### Codex

```sh
codex plugin marketplace add Technoetic/agentic-vault --ref v0.95.1
codex plugin add agentic-vault@agentic-vault-local
```

The automatic hooks run only after you have reviewed and trusted them in `/hooks`.

### Antigravity (CLI, App, IDE)

```sh
agy plugin install https://github.com/Technoetic/agentic-vault/tree/v0.95.1/antigravity
```

## Your first vault in five minutes

1. Make an empty folder and start your program in it. An existing Obsidian vault works, too.
2. Type `/vault-init MyVault Garden`. `MyVault` is the name of the vault, `Garden` the name of your first project.
   Without a project name there is no handoff note yet. The command asks about git, a backup folder and the optional
   tools one by one and turns on only what you approve.
3. Work as usual. Use `/vault-ingest` for a source document and `/vault-day` for the journal.
4. Before you close, type `/vault-session-end`.
5. Open a new conversation in the same folder and ask what comes next.

In Codex, write `$agentic-vault:agentic-vault init MyVault Garden` and
`$agentic-vault:agentic-vault session-end` instead.

To see the idea without installing anything, get the source and run one script. It builds an example vault in a
temporary folder. [Your first handoff](docs/first-handoff.md) leads through it in Korean and English.

```sh
git clone https://github.com/Technoetic/agentic-vault
cd agentic-vault
python -B scripts/first_handoff.py
```

## Commands

| Command | What it does |
|:---|:---|
| `/vault-init` | makes a vault: folders, settings, system notes and rules; with git also the commit check and a first commit |
| `/vault-session-start` | reads the last handoff and gives a short briefing |
| `/vault-ingest` | splits one source document into small linked notes |
| `/vault-process-inbox` | sorts what waits in `10-inbox/` into the knowledge folders |
| `/vault-day` | writes into the journal note of the day |
| `/vault-trace` | follows one keyword through the notes over time |
| `/vault-recall` | searches the notes and names path and line number; read-only |
| `/vault-doctor` | shows whether the notes can be loaded at the start and what to do next; read-only, unless you ask it to delete the files of the plugin |
| `/vault-harden` | runs one of the extra tools, for example for sources or lessons |
| `/vault-lint` | checks the whole vault, repairs serious problems and asks about the rest |
| `/vault-session-end` | writes the handoff, one log line and the decisions; with git it then commits on this computer |
| `/vault-upgrade` | brings the files that the plugin copied into a vault to the installed version |

In a git vault every commit is checked first. A link to a deleted note stops it, and so does a broken note header
in the folders that the setting `frontmatter_roots` lists. If a commit changes a fact, the check names lines in other
notes that may still say the old one, and notes on the same subject, if they share words. This never stops a commit.

## What it writes

- the folders from `00-meta/` to `90-assets/`, the settings in `00-meta/vault-config.json` and the system notes;
- the rules in `.claude/rules/vault-*.md`, a part of `CLAUDE.md`, and `AGENTS.md` for the other programs;
- with git: `.gitignore`, the check and its hooks in `00-meta/scripts/`, and the git setting `core.hooksPath`;
- if you agree: a block on reading some folders in `.claude/settings.json`, and the scripts and hooks of the
  optional tools in `00-meta/scripts/` and `.claude/settings.local.json`;
- the install record `00-meta/.vault-install-state.json`, a report of the check, and small records about
  sessions in `00-meta/.agentic-vault/`.

All of this is in the vault; only the git setting belongs to a larger repository when the vault is a folder inside
one. Outside the vault there are the plugin in the plugin folder of your program, the backup or output folders that
you name, and empty marker files in the temporary folder of the system. The Antigravity hooks and the optional
lesson hook make these so that they do not do the same thing twice.

## What it does not do

- The engine and the hooks that work with a vault open no network connection.
- The plugin pushes nothing over the network. In a git vault a hook blocks `git push` to a network address.
- A lesson does not become a rule without your yes.

Two things do leave the computer. What the assistant reads becomes part of the conversation and goes to the company
that runs its model. And if you have connected a long-term memory server yourself, the start command asks it once,
and the closing command shows you the sentences first and sends only those that you agree to.

## Limits

- Open the session in the top folder of the vault, the one that holds `00-meta`. In another folder there is
  no handoff. In a folder inside the vault, Claude Code and Codex get one line that says so.
- The model writes the summaries. They can be wrong or incomplete, so read the handoff yourself.
- The search finds notes that share words with your question. It does not find other words with the same
  meaning. In a very large vault it skips the rest of the notes and tells you so.
- The commit check can be skipped, for example with `git commit --no-verify`, with `git rebase`, or by a
  program that does not run git hooks. Run `/vault-lint` to check the whole vault afterwards.
- When notes are loaded at the start, passwords and keys are hidden only in known forms, for example after
  `password:` or with the beginning `ghp_` or `npm_`. The search command hides nothing. Do not write secrets in notes.
- The small record that is written when a session is closed can be missing, without a message.
- Backups do not run by themselves. A backup on the same disk does not help when the disk breaks.
- One person maintains the plugin and promises no time for an answer. Only the newest version gets corrections,
  security fixes included. If the work stops, your notes are still plain Markdown, and the license is MIT.
- The automatic tests use no login and no model. Whether Antigravity really shows the handoff in a
  conversation has not been confirmed.

## Update

A Claude Code plugin that you registered with `#v…` stays at that version. Remove the registration with
`claude plugin marketplace remove agentic-vault` and run the two install lines with the new number. Without a
number, use `/plugin marketplace update agentic-vault` and then the update in the `/plugin` window, or
`claude plugin update agentic-vault@agentic-vault` in a terminal. It updates by itself only if you switch that on.

For Codex, run `codex plugin marketplace remove agentic-vault-local` and then the two install lines with the new
number. For Antigravity, run the install line with the new number. An update does not change your vaults: run
`/vault-upgrade` in each of them.

## Remove

First clean the vault, then remove the plugin, because the command that cleans the vault is part of the
plugin. The simple way: type `/vault-doctor` in the vault and ask it to delete the files of the plugin. It
shows the list first. Or run this in a copy of this repository, with the path of your vault instead of `PATH`:

```sh
python skills/agentic-vault/scripts/vault_install_state.py uninstall --vault "PATH" --format text
```

It only shows what it would delete and what it keeps. Add `--apply` to do it. Your notes, the settings and the git
history stay. A script that a hook in `.claude/settings*.json` still uses stays, too: delete that hook and run the
command again. Then delete the lines from `agentic-vault:begin` to `agentic-vault:end` in `CLAUDE.md`, with Aside
also those from `agentic-vault:adapter aside begin` to its `end`, and commit if the vault uses git.

- Claude Code: `claude plugin uninstall agentic-vault@agentic-vault`, then `claude plugin marketplace remove agentic-vault`
- Codex: `codex plugin marketplace remove agentic-vault-local`
- Antigravity: no command has been confirmed here. The folder is `~/.gemini/config/plugins/agentic-vault`.

## More in English

[Reporting a problem and known limits](SECURITY.md) · [recall read scope](docs/recall-scope.md) ·
[capacity](docs/capacity.md) · [note lifecycle](docs/note-lifecycle.md) · [handoff folding](docs/handoff-fold.md) ·
[commits in a shared folder](docs/concurrent-commits.md) · [rules for changing this repository](AGENTS.md) ·
[license: MIT](LICENSE)
