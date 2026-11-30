# Security Policy

## Supported versions

Only the latest release line receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately. Contact the repository owner via
the GitHub "Security" tab ("Report a vulnerability"), which creates a
private advisory thread. Do not open a public issue for anything
security-sensitive.

Include what you can of: the component involved, a minimal reproduction,
the impact you see, and the git/Python versions. You will get an
acknowledgment within a few days; a fix and disclosure timeline will be
coordinated with you.

## What this tool considers in scope

The full threat model - including the layers of defense and, importantly,
what is deliberately NOT covered - is maintained in
[`references/security-model.md`](references/security-model.md). In short:

- git history content (commit subjects, author names, paths, branch
  names) is untrusted input and is treated as such end to end;
- anything that lets untrusted content escape structural isolation,
  execute commands, access files outside the checkpoint, or leak
  credentials is a vulnerability we want to hear about;
- heuristic redaction false positives/negatives are known limitations
  (documented), not vulnerabilities - the structural controls are the
  security boundary.
