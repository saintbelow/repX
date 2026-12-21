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
- **Your questions.** By default they are answered on your machine and sent
  nowhere. The one exception is Claude, and only if you turn it on (`repx claude`,
  off until you do): then your question, and the code, names and text repX looks
  up to answer it, go to Anthropic over your own account. `repx claude off`, or
  `--offline` for one run, keeps everything local.
- **The connection to Claude.** It is the only network code in repX, and it runs
  only while Claude is on. The secure link is made by the system's own `curl`; the
  key or sign-in is passed to it through a pipe and a file only you can read, never
  on the command line, and the request file is deleted the moment a reply begins.
- **The built-in model.** Text from files never reaches it, so a file can't give it
  instructions.
- **The larger model, and Claude.** They read code and strings from the file, so a
  hostile file can try to mislead their answers. Neither can do more: their tools
  only look, and names they suggest wait for you.
- **What it learns.** Lessons hold your questions and pieces of the programs you
  worked on. They are in `~/.repx/lessons.jsonl`, and `repx train forget` deletes
  them. Turn learning off when working on something confidential.
- **Your originals.** repX never writes to the file it has open.

## Report a vulnerability

Please report security problems privately to the maintainer, not in a public
issue. Include the version or commit and the steps to reproduce. Reports are
acknowledged promptly, and fixes and disclosure are coordinated with you.
