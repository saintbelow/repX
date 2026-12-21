# The models

repX answers from a model on your computer, in repX's own code, with no account and
no server. There are two of them, below. You can also connect Claude, which runs at
Anthropic instead; it is off until you turn it on, and the section at the end says
what that changes.

| | Built in | Larger, optional |
|---|---|---|
| What it is | repX's own, trained from nothing | [Qwen3 4B](https://huggingface.co/Qwen/Qwen3-4B), fine-tuned for repX |
| Size | 5.4 million parameters, 5.5 MB | 4 billion parameters, about 2.7 GB |
| What it does | picks what to look at, runs agents | reads code, explains, reasons a little, holds a conversation |
| Facts | can't invent one: repX fills in every name and claim | writes its own words, so it can be wrong |
| Learns from you | no | yes |
| Needs | nothing | about 4 GB of free memory |

Neither comes close to the well-known assistants. The larger one is about a
hundredth of their size.

## The larger model

```bash
repx brain install FILE      # once; conversations use it from then on
repx brain off               # back to the built-in one
```

It looks at the program with fifteen tools, such as `read_function`, `callers` and
`run_function`, and answers from what they return. Every step is shown beside the
answer, so you can check it. The tools only look: the model can't run the program,
change it, or rename anything without you.

Text from the file does reach this model, so a hostile program could try to talk to
it. The worst it could do is mislead an answer.

## It learns from you

These become lessons:

- names you give to functions, and names you approve
- answers you mark as right; those you mark as wrong are never used
- other conversations, which count for less
- documents you add with `repx learn FILE`

When repX has been idle for ten minutes and there is enough that is new, it
fine-tunes itself, and stops as soon as you come back. `repx train` does it now. It
doesn't touch the model: it learns a small addition of some four megabytes for the
last four layers, in `~/.repx/learned.bin`.

Before it keeps what it learned, it has to pass a set of sessions it must still
handle well. If it got worse at them, it keeps nothing.

Everything stays on your computer. Lessons hold your questions and pieces of the
programs you worked on, in `~/.repx/lessons.jsonl`. `repx train forget` deletes both
files. The switch in the Agents panel turns learning off.

## The built-in model

It writes only actions and marks. When it wants to say what a function does it
writes `<r1> <c1>`, and repX puts in the name, the address and the conclusion of its
own analysis. It can only write actions repX knows, and only point at things it has
been shown. That is enforced while it writes.

An agent is this model working alone toward a goal. A lead looks the program over,
starts others for what it finds, and sums up their reports. An agent takes at most
18 steps and only reads. Names it suggests wait for your approval.

## The library

Questions about the world are answered from a library inside repX: 161,000 pages of
Simple English Wikipedia, and answers from the Reverse Engineering and Information
Security sites of Stack Exchange. repX finds the page and the sentence, and shows
where it is from. Nothing is fetched. It can pick the wrong sentence, and the pages
date from 2023.

Beside it are 74 languages and 76 subjects described for reverse engineers, written
by hand in `knowledge/`, and any documents you add.

## How they were made

**Built in.** `tools/slm/generate.py` writes every example: it imagines a program and a
request, and a scripted expert shows what to do and say. No outside text, code or
weights are used.

**Larger.** Qwen3 4B by the Qwen team, fine-tuned here on:

| Data | Examples | Licence |
|---|---|---|
| Sessions with real programs: 293 open-source libraries, with their function names hidden, so that the true name is the answer | about 5,900 | made by repX |
| Questions people answered well on Stack Exchange, from [this collection](https://huggingface.co/datasets/HuggingFaceH4/stack-exchange-preferences) | a few thousand | CC BY-SA 4.0 |

`crates/repx-assist/examples/harvest.rs` makes the sessions. It uses repX's tools for
real, and the base model puts the answers into words. An answer that names something
the tools didn't return is thrown away.

## How well they do

**The built-in model** was examined with 205 requests written by hand, which the
generator refuses to train on. Half were kept sealed until it was finished:

| Requests understood exactly | Built-in model | repX's older keyword parser |
|---|---|---|
| the half used while building it | 98 of 103 (95%) | 26 |
| the sealed half | 98 of 102 (96%) | 36 |

It takes about 15 ms to decide on an Apple M4 Pro.

**The library**, answering 104 general questions with one quoted sentence or two:

| | Right |
|---|---|
| the 64 used while building it | 45 (70%) |
| the 40 held out | 19 (48%) |

So with the built-in model, expect a wrong or beside-the-point answer to about half of
all general questions. The source is always linked.

**The larger model** is being trained. Its scores will be here before it is released.

## Repeat it

You need an Apple silicon Mac for training. Everything else runs anywhere.

```bash
# The built-in model, in about half an hour
uv run --with mlx --with numpy --no-project python3 tools/slm/train.py 32

# The larger one
python3 tools/slm/questions.py questions.json
cargo run --release -p repx-assist --example harvest -- questions.json sessions.jsonl LIBRARY...
uv run --with mlx-lm --no-project python3 tools/slm/teach.py words QWEN sessions.jsonl ready.jsonl
uv run --with mlx-lm --with pyarrow --no-project python3 tools/slm/teach.py learn QWEN ready.jsonl DATA 8 ADAPTER
uv run --with numpy --no-project python3 tools/slm/brain.py QWEN brain.bin ADAPTER

# The exams
cargo run --release -p repx-assist --example exam -- crates/repx-slm/model/repx.slm all
cargo run --release -p repx-assist --example general
```

## Claude, when you turn it on

A model that fits a laptop doesn't match Claude, so repX lets you connect the real
thing. It is off until you choose it with `repx claude on`, or the switch in the
chat panel. You sign in with your own Anthropic account — `ant auth login`, their
own tool, or `repx claude key` to paste a key — and your account pays, usually a few
cents a question and more for an agent. repX shows the cost beside each answer.

With it on, Claude answers in the chat and runs the agents, with the same tools the
local model has: it reads the program, follows calls, reads bytes and the
control-flow graph, searches your documents, suggests names for you to approve, and
can start agents. Those tools only look; nothing runs or changes the file by itself.
Your question and what repX looks up to answer it go to Anthropic. When there is no
connection, the model on your computer answers instead and says so. Claude's answers
aren't used to train the local model. `repx claude off`, or `--offline` for one run,
keeps everything on your computer. This is repX's only use of the network; the secure
connection is made by the system's own `curl`.

## Licences

repX's code and its built-in model are MIT. The larger model is under Apache 2.0, like
the one it came from. The text in the library stays under
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), written by the
contributors of Wikipedia and Stack Exchange; every page links to its source.
