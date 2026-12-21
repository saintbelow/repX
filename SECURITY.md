# Security and responsible use

## Use it on what you may examine

repX is dual-use software for authorized work:

- software you wrote or own
- malware research in an isolated environment
- CTF competitions and teaching
- interoperability and compatibility work
- security audits you have permission for

You are responsible for following the laws and licenses that apply to you.

## Handling malware

- Opening a sample in repX doesn't start it. Neither does emulating a function:
  that runs inside repX, with no access to files or the network.
- `repx debug FILE`, and **Run the program** in the workspaces, do start it, with
  your permissions. Use them on malware only inside a disposable virtual machine.
- Anything else that touches the sample still can. Keep samples in a disposable
  virtual machine with no personal data and no open network.
- A patched copy written by repX is as dangerous as the original.

## What repX protects

- **Hostile files.** Parsers are bounds-checked and tested with damaged and
  random input. Decompression has a size limit.
- **Text from files.** Names and strings are shown as text. They can't add markup
  to a page or control sequences to a terminal.
- **The local GUI.** It listens on this machine only, needs the random token in
  the address it prints, and refuses requests from other websites. It can run
  only the file you named when starting it, never one named by the page.
- **Replies from debug servers.** They are parsed as untrusted text, like files.
- **Your questions.** They are answered on your machine and sent nowhere.
- **The built-in model.** Text from files never reaches it, so a file can't give it
  instructions.
- **The larger model.** It reads code and strings from the file, so a hostile file can
  try to mislead its answers. It can't do more: its tools only look, and names it
  suggests wait for you.
- **What it learns.** Lessons hold your questions and pieces of the programs you
  worked on. They are in `~/.repx/lessons.jsonl`, and `repx train forget` deletes
  them. Turn learning off when working on something confidential.
- **Your originals.** repX never writes to the file it has open.

## Report a vulnerability

Please report security problems privately to the maintainer, not in a public
issue. Include the version or commit and the steps to reproduce. Reports are
acknowledged promptly, and fixes and disclosure are coordinated with you.
