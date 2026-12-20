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

- repX reads files. It never runs them, so opening a sample in repX does not
  start it.
- Anything else that touches the sample still can. Keep samples in a disposable
  virtual machine with no personal data and no open network.
- A patched copy written by repX is as dangerous as the original.

## What repX protects

- **Hostile files.** Parsers are bounds-checked and tested with damaged and
  random input. Decompression has a size limit.
- **Text from files.** Names and strings are shown as text. They can't add markup
  to a page or control sequences to a terminal.
- **The local GUI.** It listens on this machine only, needs the random token in
  the address it prints, and refuses requests from other websites.
- **Your originals.** repX never writes to the file it has open.

## Report a vulnerability

Please report security problems privately to the maintainer, not in a public
issue. Include the version or commit and the steps to reproduce. Reports are
acknowledged promptly, and fixes and disclosure are coordinated with you.
