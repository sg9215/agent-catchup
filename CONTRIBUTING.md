# Contributing

Thanks for considering a contribution. This project has a small surface
and aims to stay that way.

## Ground rules

- **Zero third-party dependencies**, for both the tool and the test
  suite. If a change needs a dependency, discuss it in an issue first.
- **Read-only by default.** The only file the tool may create or modify
  is its own checkpoint. Anything that adds writes needs a very good
  reason.
- **Untrusted data stays untrusted.** Any code path that renders
  git-derived strings must go through `sanitize_untrusted()` and the
  renderer audit. If your change touches rendering, extend
  `ALLOWED_HEADINGS`-style scaffolding rather than interpolating raw
  strings.
- **Every bug fix ships with a regression test** that fails without the
  fix.

## Workflow

1. Fork, then create a feature branch from `main`.
2. Make your change. Keep it focused; one concern per pull request.
3. Run the full suite and keep it green:

   ```bash
   python -m unittest discover -s tests -v
   python -m py_compile scripts/catchup.py
   ```

4. Update `README.md`, `SKILL.md`, `references/`, `CHANGELOG.md` and the
   examples if your change affects behavior or output shape.
5. Open a pull request describing the problem, the change, and how you
   tested it.

## Adding checks or categories

New file categories, context-file rules, or redaction patterns are all
welcome, but:

- redaction patterns must be conservative and come with examples of both
  what they catch and what they must NOT catch (false positives on
  legitimate commit messages are a real cost);
- new categories must not reorder the briefing format without a
  `references/briefing-format.md` update.

## Reporting security issues

See [SECURITY.md](SECURITY.md) - private disclosure only, please.
