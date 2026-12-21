# The model

repX comes with a small language model of its own. It runs the conversation in
`repx chat` and the workspaces, and it runs the agents. It is part of the program:
there is no account, no server and nothing to download.

## What it does, and what it doesn't

The model decides **what to look at** and **how to say it**. It never supplies a
fact. When it wants to tell you what a function does, it writes a mark such as
`<r1> <c1>`, and repX replaces the mark with the name, address and conclusion its
own analysis produced. So a wrong answer can be about the wrong thing, but it
can't contain an invented function, address or claim.

It can only write actions repX knows how to carry out, and only point at things it
has been shown. That is enforced while it writes, not asked of it.

With about 5.4 million parameters it is thousands of times smaller than the
well-known assistants. It can't hold knowledge or reason at length, so it looks
things up.

## What it knows

| Source | Holds |
|---|---|
| The open file | everything repX's analysis found |
| `knowledge/` | 74 languages and 76 subjects: how to spot them in a binary and how to read them. Written by hand, included in the program |
| The web | anything else: Wikipedia, Stack Overflow and the Reverse Engineering site |
| `~/.repx/knowledge.jsonl` | every page it has read, so that a thing is looked up once |

`repx learn SUBJECT` puts an agent on a subject. It finds the main article, reads
on through related ones and keeps them. `repx knowledge` lists what was learned,
and `repx knowledge forget NAME` removes it.

## What is sent

- **Only the words of your question**, to `en.wikipedia.org` and
  `api.stackexchange.com`, over HTTPS. A function's name is left out unless you ask
  for a web search in so many words. A lead agent may also look up a library or
  tool that repX's own signatures recognised, by its public name.
- **Never the file**, or any part of it.
- `repx web off`, the switch in the Agents panel, or `--offline` for one run turns
  it off. Everything else keeps working.

What comes back is treated as untrusted text. It is quoted to you with a link to
its source. The model is told only that something was found, never what it says, so
a page can't give it instructions.

repX picks the sentence that best matches the question. It doesn't check whether
the page is right, and it can pick the wrong sentence.

## Agents

An agent is the same model working alone toward a goal: it takes a step, looks at
the result, and decides the next. A lead looks the program over and starts others
for what it finds, such as networking, cryptography or unsafe calls, then sums up
their reports.

An agent takes at most 18 steps and only reads. It can't run the program, change
it, or rename anything: names it suggests wait for your approval.

## How it was made

Nobody's text, code or weights were used. `tools/slm/generate.py` writes every
training example: it imagines a program and a request, and a scripted expert shows
what to do and say. Requests are built from phrase lists and are misspelt now and
then, as people's are.

```bash
# On an Apple silicon Mac:
uv run --with mlx --with numpy --no-project python3 tools/slm/train.py 32
```

Training starts from random numbers and takes about half an hour. Two runs don't
give exactly the same model.

## How well it does

@@SCORES@@

Run them yourself:

```bash
cargo run --release -p repx-assist --example exam -- crates/repx-slm/model/repx.slm all
cargo run --release -p repx-assist --example general -- /tmp/pages      # uses the web
python3 tools/slm/generate.py 200 777 /tmp/lessons.jsonl
cargo run --release -p repx-slm --example lessons -- crates/repx-slm/model/repx.slm /tmp/lessons.jsonl
```

## Its files

| Path | Contents |
|---|---|
| `tools/slm/spec.py` | the actions and marks the model and repX share |
| `tools/slm/generate.py`, `subjects.txt` | the examples |
| `tools/slm/train.py`, `tokens.py` | training |
| `tools/slm/exam.txt`, `general.txt` | the exams; the generator refuses to use their questions |
| `crates/repx-slm` | the weights, and the code that runs them, in plain Rust |
| `crates/repx-assist/src/desk.rs`, `crew.rs` | the actions, the conversation and the agents |
| `crates/repx-assist/src/web.rs`, `knowledge.rs` | choosing pages and sentences, and remembering them |
