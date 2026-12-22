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
- **What reaches the network.** Only two things: a debug server you name with
  `--connect`, and the Malware Atlas in `repx serve`, whose collector downloads
  public threat feeds ([ATLAS.md](docs/ATLAS.md)). Nothing about your files is
  sent anywhere. `repx gui` and `repx serve` listen on this machine only.
- **Your originals.** repX never writes to the file it has open.

## Report a vulnerability

Please report security problems privately to the maintainer, not in a public
issue. Include the version or commit and the steps to reproduce. Reports are
acknowledged promptly, and fixes and disclosure are coordinated with you.
