# Changelog

All notable changes to this project are documented in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-11-30

First public release.

### Added

- `init` / `status` / `brief` / `checkpoint` commands with a per-repo
  checkpoint stored inside the git directory (atomic writes, mode 0600,
  strict schema validation on load).
- Markdown and JSON briefings: commits behind, changed files by category,
  agent-relevant files to re-read, worktree state, capped and
  token-priced, with suggested next steps.
- First-visit fingerprint mode (`brief --full`): file count, language
  breakdown, top-level layout, agent-relevant files.
- Injection hardening: untrusted-data sanitizer (control characters, ANSI
  escapes, bidi and zero-width codepoints stripped; backticks neutralized;
  per-field length caps), single-line code-span isolation under an explicit
  DATA BOUNDARY notice, conservative injection-phrase redaction
  (`--no-redact` to disable), and a runtime output audit (heading
  allow-list, backtick balance, codepoint re-check).
- Hardened git access: argv-only subprocess invocation, system/global
  config disabled via `GIT_CONFIG_GLOBAL`/`GIT_CONFIG_SYSTEM`, local-alias
  preflight check, `GIT_TERMINAL_PROMPT=0`, `GIT_OPTIONAL_LOCKS=0`,
  hex validation of every commit id before it is passed back to git,
  per-invocation timeouts and output caps enforced while reading.
- 67 adversarial tests across 17 attack categories, zero third-party
  dependencies for both the tool and the test suite.
- Examples: reproducible demo repository builder with a deliberate
  prompt-injection commit, plus the real captured briefing.

### Security

- No network access, no shell execution, no file contents read; the only
  write is the checkpoint file. `brief` and `status` are tested to be
  fully side-effect free. Full threat model in
  `references/security-model.md`.
