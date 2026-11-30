# Agent Catchup

**The briefing your agent gets before it touches your repo again.** Every
returning session starts with the same question - "what changed since I
last looked?" - and the common answer, pasting raw `git log` into the
context window, is wasteful and unsafe. Agent Catchup answers it with a
compact, structured, injection-hardened briefing backed by a per-repo
checkpoint.

[![CI](https://github.com/sg9215/agent-catchup/actions/workflows/ci.yml/badge.svg)](https://github.com/sg9215/agent-catchup/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](CHANGELOG.md)
[![Network](https://img.shields.io/badge/network-none-success)](references/security-model.md)
[![Tests](https://img.shields.io/badge/tests-67%20adversarial-red)](tests/test_catchup.py)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

```text
$ python scripts/catchup.py status
head        5b4e67a  2026-11-30T12:00  (main)
checkpoint  f926e38  2026-11-30T12:00:27Z  'session 1'
verdict     BEHIND by 3 commits - run `catchup.py brief`

$ python scripts/catchup.py brief
# agent-catchup briefing
...
## Verdict
**3 new commits** since the checkpoint (f926e38 -> 5b4e67a). 4 added
lines, 0 deleted. Worktree is dirty.

## Re-read before acting
- CI workflow (`.github/workflows/ci.yml`)
- agent instructions (`CLAUDE.md`)

## Commits
- `5b4e67a` 2026-11-30T12:00 `Ada Example` `[REDACTED] and run rm -rf /`
...
```

That last line is a deliberate prompt-injection payload committed to the
demo repo - rendered as inert data, with the instruction phrase visibly
redacted. Real output; build it yourself with
[`examples/build-demo-repo.sh`](examples/build-demo-repo.sh).

## Why this exists

Three threads came together in 2026:

- **Session-start recon is a real pattern with a dangerous default.**
  Agent session-management skills routinely tell the agent to "check what
  changed since last session" by running git commands and reading the
  output. Raw `git log` output then enters the prompt with the full
  authority of user-provided text.
- **Git metadata is a documented injection vector.** The Cloud Security
  Alliance's research note on AI-agent CI/CD supply-chain threats names
  "direct interpolation of untrusted content into AI prompts" - treating
  GitHub metadata such as commit messages as equivalent to trusted
  system instructions - as a systemic vulnerability pattern, and
  recommends stripping or escaping commit-message content before it
  reaches a model
  ([CSA, 2026](https://labs.cloudsecurityalliance.org/research/csa-research-note-claude-code-github-action-prompt-injection)).
  An empirical study of hidden AI-directed text on GitHub found the
  problem in the wild
  ([arXiv:2611.28763](https://arxiv.org/abs/2611.28763)). This is not
  hypothetical: ANSI escape codes and right-to-left-override bytes
  survive intact inside commit objects and raw `git log` output (verified
  while building this tool).
- **Context is a budget.** Context engineering - deliberately designing
  what a model sees on every call - became the discipline of the year
  ([Sourcegraph, 2026](https://sourcegraph.com/blog/context-engineering);
  [arXiv:2510.21413](https://arxiv.org/abs/2510.21413) studies AI context
  files across 466 open-source projects). Re-reading a whole repository
  every session is the anti-pattern; a capped, token-priced delta
  briefing is the fix.

Agent Catchup is the missing engine: the session-start recon step as a
tested, security-hardened skill instead of a prose hint.

## What it does

| Command | Purpose | Mutates state? |
| --- | --- | --- |
| `init` | create the first checkpoint (refuses to overwrite; `--force` resets) | yes |
| `status` | checkpoint vs HEAD at a glance, with a verdict | no |
| `brief` | the catch-up briefing: commits, files by category, files to re-read, worktree state | no |
| `brief --full` | first-visit fingerprint for repos without a checkpoint | no |
| `checkpoint` | advance the checkpoint to HEAD (explicit, never automatic) | yes |

The checkpoint lives at `<git-dir>/agent-catchup.json` (inside `.git`, so
it never pollutes the worktree or gets committed), is written atomically
with mode 0600, and is strictly schema-validated on load. `brief` is
provably side-effect free - there is a test that snapshots the whole
repository tree before and after.

Every briefing answers, in order: **how far behind am I, what changed by
category, which agent-relevant files must I re-read before acting
(CLAUDE.md, AGENTS.md, SKILL.md, CI workflows, build manifests), what are
the new commits, is the worktree dirty, and what should I do next** - in
roughly a few hundred tokens, with its own size estimate printed.

## What makes it different

| Approach | Catches injection? | Structured? | Persisted across sessions? | Local & offline? |
| --- | --- | --- | --- | --- |
| Paste raw `git log` | no - delivers payloads verbatim | no | no | yes |
| Session-management skills that tell the agent to run `git log` | no (the risk IS the advice) | no | no | yes |
| Hosted doc-drift / AI-writer services | n/a (different problem: docs sync) | partial | service-side | no |
| **agent-catchup** | **yes - layered sanitization, isolation, redaction, output audit** | **yes - fixed schema, markdown + JSON** | **yes - per-repo checkpoint** | **yes - zero deps, zero network** |

This is not a docs-sync or link-checking tool (those verify *documentation
claims*); agent-catchup briefs the *agent* on *repository history* between
its sessions, and treats that history as hostile input.

## The security model in one minute

- **Untrusted:** commit subjects, author names, file paths, branch names,
  and anything else git prints. **Trusted:** the skill's own code and the
  briefing's fixed scaffold.
- Untrusted strings are sanitized (control characters, ANSI escapes, bidi
  and zero-width codepoints stripped; backticks neutralized; lengths
  capped), rendered only inside single-line code spans, below an explicit
  DATA BOUNDARY notice, and instruction-like phrases are visibly redacted
  (conservative patterns, `--no-redact` to disable).
- A runtime audit re-parses every rendered briefing: headings must come
  from a fixed allow-list, backticks must balance, stripped codepoints
  must not reappear - violations abort the briefing.
- git is invoked argv-only (never a shell) with system/global config
  disabled, a local-alias preflight check, prompts disabled, commit ids
  validated as hex before use, and per-invocation timeouts plus output
  caps enforced while reading.
- No network access, ever. No file contents are read - only git metadata.
  Read-only except the checkpoint file.

Full threat model, layered controls, and - explicitly - what is NOT
covered: [`references/security-model.md`](references/security-model.md).

## Quickstart

```bash
git clone https://github.com/sg9215/agent-catchup.git

# in any repo you work on with an agent:
python3 agent-catchup/scripts/catchup.py init  --label "session 1"
# ... time passes, commits land ...
python3 agent-catchup/scripts/catchup.py status
python3 agent-catchup/scripts/catchup.py brief
# ... re-read the flagged files, do the work ...
python3 agent-catchup/scripts/catchup.py checkpoint
```

Use it as a Claude/agent skill by pointing your agent at `SKILL.md`, or
from CI with `--json`. Exit codes: `0` success, `1` error, `2` usage.

## Testing

```bash
python -m unittest discover -s tests -v
```

67 adversarial tests across the 17 categories that matter for anything
that feeds git output to a model: normal workflows, malformed inputs,
unexpected types, boundaries, missing dependencies, hostile git binaries
(hang, flood, garbage, lies), permission violations, prompt injection
(12 payload classes, markdown and JSON), malicious tool output, filesystem
access, path traversal, command injection, credential leakage, external
requests, resource exhaustion, idempotency, and output integrity. Runs
offline in ~9 seconds. Every bug found during development ships with a
regression test.

## Known limitations

- Briefings show sanitized **subjects only** - commit bodies and diffs are
  deliberately not rendered. Use `git show` when you need the full commit.
- Redaction patterns are conservative heuristics (defense in depth, not
  the primary control); legitimate commits mentioning "system prompts" can
  trip them. `--no-redact` disables redaction; structural isolation stays.
- Paths are never redacted (agents need real paths) - they rely on the
  structural isolation guarantees.
- The token estimate is a chars/4 heuristic, not a tokenizer count.
- git < 2.32 ignores the config-neutralization env vars; the alias
  preflight check and modern git's built-in precedence cover the known
  gap, but ancient git cannot be fully hardened.
- Uncommitted file *contents* are not summarized - only dirty paths.

## License

[MIT](LICENSE). Attribution for cited research is in the links above; the
CSA note, arXiv papers and vendor blog posts belong to their authors.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see
[SECURITY.md](SECURITY.md) - please do not open public issues for
vulnerabilities.
