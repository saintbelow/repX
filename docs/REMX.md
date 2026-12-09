# remX — repX's own model engine

remX runs open-weight language models **inside repX**: no Ollama, no Python,
no server, no network. It is a from-scratch Rust inference engine with zero
third-party dependencies (`crates/remx`), and it powers `repx ask`,
`repx chat`, `repx explain`, `repx serve` and the web terminal.

What remX is not: a model someone trained. Training a capable model takes
trillions of tokens and a GPU cluster; remX runs models others trained and
published (for example Qwen3, Apache-2.0) and keeps their licenses. What makes
it repX's own is the engine, the reverse-engineering persona and command
grounding, the memory the analyst builds up, and the integration with repX's
analysis.

## Using it

```bash
repx models                                   # what remX can run, by tier
repx ask "what does lea rax, [rip+0x10] compute?"
repx ask "what is this and is it packed?" --file ./sample.bin
repx chat --file ./sample.bin                 # /save /remember /reset /exit
repx explain ./sample.bin                     # rule findings + a remX read
repx remember "func 280 is the license check" --file ./app.wasm
repx memory --export sft.jsonl                # approved Q&A as fine-tuning data
repx serve                                    # web UI + remX on 127.0.0.1:8000
```

Models are found in `~/.repx/models/*.gguf` (or `$REPX_MODELS`) and in
Ollama's store (`~/.ollama/models`, or `$OLLAMA_MODELS`): Ollama's blobs are
plain GGUF files, so a model pulled with `ollama pull` runs in remX with no
Ollama process. `--model` takes a path, a name (`qwen3-coder:30b`), a tier, or
`auto` — the largest runnable model within 85% of RAM, preferring official
builds over third-party variants of the same size.

## Tiers

Each step up is roughly ×4–×10 in parameters. A bigger GGUF is a drop-in.

| tier | parameters | where it runs | example |
|---|---|---|---|
| nano | < 1B | a browser tab (wasm) or anywhere | Qwen3-0.6B Q8_0, 609 MB |
| small | 1–4B | laptops, fast | Qwen3-1.7B / 4B |
| base | 4–15B | workstations | Qwen2.5-Coder-7B |
| large | 15B+ (MoE counts total) | ≥ 24 GB RAM | Qwen3-Coder-30B-A3B Q4_K_M, 17.3 GB |

Small models answer quickly and are often wrong on technical detail; the
large tier is the one to trust for analysis. A 17.3 GB model on a 24 GB
machine works, but with other apps open part of it is re-read from disk and
generation slows down; `repx` says so when it loads.

## Supported

- **Architectures** (`general.architecture`): `llama` (Llama 2/3, Mistral,
  SmolLM2), `qwen2`, `qwen3`, `qwen3moe`. Others are listed by `repx models`
  as not runnable yet.
- **Tensor formats**: F32, F16, BF16, Q4_0, Q4_1, Q5_0, Q5_1, Q8_0, Q4_K,
  Q5_K, Q6_K (Q4_K_M, Q5_K_M, Q6_K and Q8_0 files). Not yet: Q2_K, Q3_K, IQ.
- **Tokenizer**: byte-level BPE (`tokenizer.ggml.model = gpt2`) with the
  `qwen2`, `llama-bpe` and `gpt2` pre-tokenizers. Not yet: SentencePiece.
- **Chat formats**: ChatML (Qwen, SmolLM; Qwen3's hybrid reasoning is
  switched off with an empty think block), Llama 3, and a plain fallback.

## How it works

| piece | file | notes |
|---|---|---|
| GGUF | `gguf.rs` | bounds-checked parser; `mmap(2)` via FFI on unix, so 17 GB maps instantly and pages in on demand |
| kernels | `quant.rs`, `neon.rs`, `wsimd.rs` | weights stay quantized; activations are quantized to 8 bits once per product and dotted with integer math (the llama.cpp CPU scheme). AArch64 uses `sdot` (inline asm, runtime-detected) or baseline NEON; browsers use wasm SIMD |
| batching | `model.rs` | prompts run 128 tokens per pass; each weight row is unpacked once and dotted with every token; experts run once over the tokens that chose them; query heads sharing a KV head read it together |
| model | `model.rs` | RMSNorm, grouped-query attention, RoPE (normal/NeoX, Llama 3 frequency factors), Qwen3 per-head Q/K norms, SwiGLU, top-k softmax routing |
| threads | `pool.rs` | persistent pool; workers spin briefly then park; tasks are claimed atomically so P- and E-cores share evenly |
| generation | `chat.rs` | a step-by-step state machine (one prompt chunk or one token per step) that the CLI loops, the server streams and the browser worker yields between; the KV cache is reused for a shared prefix, so follow-up turns only read new tokens |
| catalog | `catalog.rs` | `~/.repx/models` + Ollama manifests (digests validated, so a hostile manifest can't point outside the blob store) |

## Verified

On an Apple M4 Pro (12 cores, 24 GB):

- **Against Ollama 0.40.3**, Qwen3-Coder-30B-A3B Q4_K_M, greedy decoding, five
  prompts (raw text, code, assembly, a ChatML turn): in precise mode
  (`--precise`: f32 math) remX's output is **identical on all five — 240 of
  240 tokens**. That checks the tokenizer, RoPE, attention, Q/K norms, Q4_K
  and Q6_K decoding, and 128-expert routing against an independent engine.
- In the default fast mode two of five are identical and the rest diverge
  after 55–167 characters, at near ties: 8-bit activations (llama.cpp's CPU
  scheme) shift logits slightly from GPU float math. At the first divergence,
  precise mode picks Ollama's token.
- **Every kernel** (11 formats, portable / baseline NEON / `sdot` / wasm SIMD,
  row and unpacked forms) is tested against dequantized reference math.
- **Batched == sequential**: a tiny random model built in memory
  (`remx::toy`, dense and MoE, Q4_K/Q5_K/Q6_K/Q8_0) must give the same logits
  for a batched prompt as for one token at a time, at 1 and 4 threads.
- **Browser == native**: the wasm build's greedy output matches the native
  one token for token (Qwen3-0.6B Q8_0, 60 tokens).

Speeds measured on the same machine:

| model | where | reading the prompt | writing |
|---|---|---|---|
| Qwen3-0.6B Q8_0 | native, 8 threads | ~510 tok/s | 124–151 tok/s |
| Qwen3-0.6B Q8_0 | Chrome tab, wasm SIMD, 1 thread | ~45 tok/s | 16–30 tok/s |
| Qwen3-Coder-30B-A3B Q4_K_M | native, 8 threads | 18–37 tok/s | 22–31 tok/s resident, 12–15 when paging |

The 30B's speed depends on how much of its 17.3 GB stays in RAM.

## Memory: how remX grows

The analyst teaches remX; the model never writes memory itself.

- `repx remember <note> [--file F]`, `/remember` in chat, `remember` in the
  web shell — a note, filed under the file's content hash when given.
- `repx ask … --save` (asks first on a terminal), `/save` in chat, or
  `remember` alone in the web shell — keeps a question with its approved
  answer.
- Recall: each prompt gets the most relevant notes (BM25 over words, plus a
  strong boost for notes about the same file), marked as human-approved and
  possibly outdated.
- `repx memory --export sft.jsonl` writes approved Q&A as chat-format JSONL
  for a LoRA fine-tune of the base model (e.g. with unsloth or llama.cpp's
  tools). That is the honest path to weights that are more repX's own.

Storage: `~/.repx/remx/memory.jsonl` (or `$REPX_MEMORY`); in a browser tab
without `repx serve`, `localStorage`.

## repx serve

Serves `site/` and a same-origin API on **127.0.0.1 only**:

| | |
|---|---|
| `GET /api/remx` | `{state: loading/ready/none/error, model, describe, tier, params, active_params, quant, threads}` |
| `POST /api/remx/chat` | `{messages:[{role,content}], max_tokens?, temperature?, hash?}` → NDJSON: `{"prefill":[done,total]}`, `{"t":"text"}`, then `{"done":{…}}` or `{"error":"…"}` |
| `GET /api/remx/memory?q=&hash=` | recalled notes |
| `POST /api/remx/remember` | `{text, question?, file?, hash?}` |

Other websites can't use it from your browser: API calls need a loopback
`Host` (defeats DNS rebinding), a same-origin `Origin` when one is sent, and
`Content-Type: application/json` on POST (a cross-site form can't send that
without a CORS preflight, which this server never approves). Static files
refuse `..`, encoded `..`, and hidden paths. Closing the tab stops
generation.

## In the web terminal

`ask <question>` (the loaded file's facts go with the first question),
`newchat`, `stop` (or Esc / Ctrl-C), `model`, `model load` (pick a `.gguf` to
run in the tab), `remember [note]`, `memory`; and **[ ASK REMX ]** on the
findings panel. Under `repx serve` the page uses the server's model (any
tier); on static hosting it runs a model the user loads into a Web Worker. The
file never leaves the machine either way.

## Safety properties

- Message content is encoded with special tokens disabled: a binary whose
  strings contain `<|im_start|>system` can't open a new turn.
- File strings stay inside the fenced untrusted-data block repX already uses,
  and the system prompt says to treat them as data.
- The model gets text in and text out. No tools, no file access, no way back
  into repX; it proposes, the analyst decides.
- remX doesn't phone home: there is no networking code in `crates/remx`.
