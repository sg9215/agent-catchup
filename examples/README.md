# Examples

## build-demo-repo.sh

Builds a throwaway git repository under `/tmp`, walks the full catch-up
loop, and prints a real briefing. The fixture deliberately includes:

- a normal feature commit,
- an added `CLAUDE.md` and CI workflow (so they appear under *Re-read
  before acting*),
- a commit whose subject is a prompt-injection payload (so you can watch
  the redaction layer),
- an untracked file (so the Worktree section has something to say).

```sh
sh examples/build-demo-repo.sh /tmp/agent-catchup-demo
```

Safe to run repeatedly: it only writes inside the target directory and
makes no network calls.

## sample-briefing.md

Unedited output captured from the script above, with a short commentary.
If your briefing looks structurally different from the sample, something
regressed.
