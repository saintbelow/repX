# Security & Responsible Use

repX is dual-use security software. It is built for **authorized** reverse
engineering and binary analysis, including:

- analyzing software you wrote or own;
- malware research in a controlled, isolated environment;
- CTF competitions and security education;
- interoperability and compatibility work;
- authorized security audits and pentests.

**Only analyze binaries you own or have explicit permission to examine.** You are
responsible for complying with the laws and license agreements that apply to you.

## Safe handling of malware samples

- Triage in repX today reads bytes only; it does **not** execute the target.
- When dynamic analysis lands it will be **sandboxed and opt-in**. Until then,
  never run untrusted samples on a host you care about — use an isolated,
  disposable VM with no sensitive data and controlled networking.

## Reporting a vulnerability in repX

Please report security issues privately to the maintainer rather than opening a
public issue. Include steps to reproduce and the affected version/commit. We aim
to acknowledge reports promptly and coordinate a fix and disclosure timeline.

## Scope of the AI assistant

The planned assistant *proposes* changes (annotations, renames, patch
suggestions). A human reviews and approves before anything is written. repX does
not perform autonomous or unbounded modification of binaries.
