#!/usr/bin/env python3
"""Fine-tune Qwen3 4B for repX, on an Apple silicon Mac.

    uv run --with mlx-lm --with pyarrow --no-project python3 tools/slm/teach.py words QWEN SESSIONS READY
    uv run --with mlx-lm --with pyarrow --no-project python3 tools/slm/teach.py chat QWEN READY CHATS
    uv run --with mlx-lm --with pyarrow --no-project python3 tools/slm/teach.py learn QWEN READY,CHATS DATA HOURS ADAPTER

`words` takes the sessions that harvest.rs made and has the model put each draft
into its own words. An answer that names something its tools didn't return is
thrown away. `chat` has it answer small talk in the voice it was given, so that it
keeps that too. `learn` trains a small set of extra weights (LoRA) on those sessions
and on questions that people answered on Stack Exchange; brain.py then adds them
to the model. Only what the assistant says is learned, not what it reads.

Both can be stopped and started again.
"""
import glob, json, math, os, random, re, sys, time

import mlx.core as mx
import mlx.nn as nn
import mlx.optimizers as optim
import numpy as np
from mlx.utils import tree_flatten, tree_map, tree_unflatten
from mlx_lm import load

THINK = "<think>\n\n</think>\n\n"
WIDTHS = (384, 640, 1024, 1600)
EXACT = re.compile(r"`([^`]+)`|\b(0x[0-9a-f]+|[A-Za-z]+_[A-Za-z0-9_]+|sub_[0-9a-f]+)\b")

def turns(session):
    """A session as repX writes it down: (text, whether the model wrote it)."""
    out = []
    for who, text in session:
        if who == "assistant":
            out += [("<|im_start|>assistant\n" + THINK, False), (text + "<|im_end|>", True), ("\n", False)]
        elif who == "tool":
            out.append((f"<|im_start|>user\n<tool_response>\n{text}\n</tool_response><|im_end|>\n", False))
        else:
            out.append((f"<|im_start|>{who}\n{text}<|im_end|>\n", False))
    return out

# ---- putting drafts into words ----

def honest(answer, session):
    """Whether everything it names was in front of it."""
    seen = "\n".join(t for _, t in session)
    return all((a or b).strip("()") in seen for a, b in EXACT.findall(answer))

def write(model, tok, prompts, most=180, warmth=0.0):
    """Continue several prompts at once. Without warmth it takes the likeliest word."""
    from mlx_lm.models.cache import make_prompt_cache
    wide = max(map(len, prompts))
    # Padding goes in front, so that all of them end at the same place.
    x = mx.array([[tok.eos_token_id] * (wide - len(p)) + p for p in prompts])
    pad = mx.array([wide - len(p) for p in prompts])
    cache = make_prompt_cache(model)
    end = {tok.eos_token_id, tok.convert_tokens_to_ids("<|im_end|>")}
    outs, live = [[] for _ in prompts], [True] * len(prompts)
    # Without a mask the padding would be read as text; repeated end marks
    # do little harm, and prompts of similar length keep it short.
    logits = model(x, cache=cache)[:, -1]
    for _ in range(most):
        y = mx.random.categorical(logits / warmth) if warmth else mx.argmax(logits, axis=-1)
        mx.eval(y)
        for i, t in enumerate(y.tolist()):
            if live[i]:
                if t in end:
                    live[i] = False
                else:
                    outs[i].append(t)
        if not any(live):
            break
        logits = model(y[:, None], cache=cache)[:, -1]
    return [tok.decode(o).strip() if not l else "" for o, l in zip(outs, live)]

def named(session):
    """The function, its true name and its code, if this session is about naming."""
    for i, (who, text) in enumerate(session):
        if who == "assistant" and '"suggest_name"' in text:
            a = json.loads(text.split("\n")[1])["arguments"]
            return a["function"], a["name"], session[i - 1][1]
    return None

def asked(l):
    """What to ask the model for, to finish this session."""
    n = named(l)
    if n:
        told = [["system", "You explain decompiled code briefly and exactly."],
                ["user", f"{n[2]}\n\nIn the original source this function is called `{n[1]}`. In one or two short sentences, say what the code does, so that the name makes sense. "
                         "Say only what the code shows. Don't begin with the function's name, and don't mention that you were told it."]]
    else:
        k = max(i for i, t in enumerate(l) if t[0] == "draft")
        told = [t for t in l[:k] if t[0] != "draft"] + [["system",
                "Now answer the user in one to five short sentences, or a short list. Use only what the tool results show. Put exact names in backticks. "
                "Don't mention the tools, and don't offer more help. These facts matter most:\n" + l[k][1]]]
    return "".join(t for t, _ in turns(told)) + "<|im_start|>assistant\n" + THINK

def finished(l, a):
    """The session with the model's words in it, or None if they won't do."""
    if not 25 < len(a) < 1500 or "<tool" in a or not honest(a, l):
        return None
    n = named(l)
    if not n:
        k = max(i for i, t in enumerate(l) if t[0] == "draft")
        return [["assistant", t] if w == "draft" else [w, t] for w, t in l[:k]] + [["assistant", a]]
    why = re.sub(r"\s+", " ", a.replace("`", "")).strip()
    short = why if len(why) < 170 else why[:170].rsplit(" ", 1)[0]
    call = '<tool_call>\n{"name": "suggest_name", "arguments": ' + json.dumps({"function": n[0], "name": n[1], "reason": short}, ensure_ascii=False) + "}\n</tool_call>"
    return [[w, call if '"suggest_name"' in t and w == "assistant" else t] for w, t in l[:-1]] + [["assistant", f"I've suggested `{n[1]}` for `{n[0]}`. {a}"]]

def words(folder, sessions, ready):
    model, tok = load(folder)
    nn.quantize(model, bits=8)
    lines = [json.loads(l) for l in open(sessions)]
    done = sum(1 for _ in open(ready)) if os.path.exists(ready) else 0
    random.Random(4).shuffle(lines)
    # Sessions without a draft are finished as they are.
    plain = [l for l in lines if all(w != "draft" for w, _ in l) and not named(l)]
    drafts = [l for l in lines if any(w == "draft" for w, _ in l) or named(l)]
    drafts.sort(key=lambda l: sum(len(t) for _, t in l))
    out = open(ready, "a")
    if done == 0:
        for l in plain:
            out.write(json.dumps(l, ensure_ascii=False) + "\n")
        out.flush()
        os.makedirs(ready + ".at", exist_ok=True)
    at = max([int(f) for f in os.listdir(ready + ".at")] or [0])
    start, kept, tried = time.time(), 0, 0
    while at < len(drafts):
        batch = drafts[at : at + 8]
        prompts = [tok.encode(asked(l), add_special_tokens=False)[-3000:] for l in batch]
        for l, a in zip(batch, write(model, tok, prompts)):
            tried += 1
            l = finished(l, a)
            if l:
                out.write(json.dumps(l, ensure_ascii=False) + "\n")
                kept += 1
        out.flush()
        at += len(batch)
        open(os.path.join(ready + ".at", str(at)), "w").close()
        if at // 8 % 10 == 0:
            print(f"{(time.time() - start) / 60:5.1f} min  {at} of {len(drafts)}, kept {kept} of {tried}", flush=True)
    print(f"finished: kept {kept} of {tried}", flush=True)

STIFF = re.compile(r"language model|\bas an AI\b|\bjust an? (tool|AI|program)\b|(can|may) I (assist|help) you|here to (help|assist)|assist you|let me know if|feel free to|<", re.I)

def chat(folder, ready, chats, times=7):
    """Small talk, answered in the voice of the instructions it will be used with."""
    model, tok = load(folder)
    nn.quantize(model, bits=8)
    here = os.path.dirname(os.path.abspath(__file__))
    threads = [l.strip().split(" | ") for l in open(os.path.join(here, "smalltalk.txt"), encoding="utf-8") if l.strip() and not l.startswith("#")]
    systems = sorted({json.loads(l)[0][1] for l in open(ready)}, key=len)
    rng, out, kept = random.Random(8), open(chats, "w"), 0
    todo = [(t, rng.choice(systems)) for _ in range(times) for t in threads]
    mx.random.seed(11)
    for at in range(0, len(todo), 8):
        group = [[["system", s]] for _, s in todo[at : at + 8]]
        for turn in range(3):
            for l, (t, _) in zip(group, todo[at : at + 8]):
                l.append(["user", t[turn]])
            texts = ["".join(x for x, _ in turns(l)) + "<|im_start|>assistant\n" + THINK for l in group]
            for l, a in zip(group, write(model, tok, [tok.encode(x, add_special_tokens=False) for x in texts], 130, 0.7)):
                l.append(["assistant", a])
        for l in group:
            # Up to the first answer that falls back into the usual phrases.
            good = 0
            while 2 + 2 * good < len(l) and l[2 + 2 * good][1] and not STIFF.search(l[2 + 2 * good][1]):
                good += 1
            if good:
                out.write(json.dumps(l[: 1 + 2 * good], ensure_ascii=False) + "\n")
                kept += 1
        out.flush()
        if at // 8 % 10 == 0:
            print(f"{at} of {len(todo)}, kept {kept}", flush=True)
    print(f"finished: kept {kept} of {len(todo)}", flush=True)

# ---- learning ----

def exchange(data, system):
    """Questions people answered well, from the sites about this."""
    import pyarrow.parquet as pq
    from markup import text_of
    out = []
    for site, least in (("reverseengineering", 2), ("security", 7), ("crypto", 6)):
        for f in glob.glob(os.path.join(data, f"*__{site}.*.parquet")):
            for r in pq.read_table(f).to_pylist():
                a = max(r["answers"], key=lambda a: (a["pm_score"], a["selected"]))
                q, t = text_of(r["question"]), text_of(a["text"])
                fine = a["pm_score"] >= least and 40 < len(q) < 1400 and 160 < len(t) < 1900
                # Answers that lean on a link, a picture or another comment say little here.
                if fine and t.count("http") < 3 and not re.search(r"@\w|above answer|other answer|this answer|EDIT|screenshot|in the comments", t):
                    out.append([["system", system], ["user", q], ["assistant", t]])
    return out

def rows(tok, sessions):
    out = []
    for l in sessions:
        ids, mine = [], []
        for text, own in turns(l):
            e = tok.encode(text, add_special_tokens=False)
            ids += e
            mine += [own] * len(e)
        if len(ids) <= WIDTHS[-1] and any(mine):
            out.append((ids, mine))
    return out

def learn(folder, ready, data, hours, adapter, rank=16, scale=10.0):
    from mlx_lm.tuner.trainer import grad_checkpoint
    from mlx_lm.tuner.utils import linear_to_lora_layers
    model, tok = load(folder)
    model.freeze()
    params = {"rank": rank, "scale": scale, "dropout": 0.0}
    linear_to_lora_layers(model, len(model.layers), params)
    model.train()
    # Work each layer out again on the way back; keeping them all takes more
    # memory than a laptop has.
    grad_checkpoint(model.layers[0])
    size = sum(v.size for _, v in tree_flatten(model.trainable_parameters()))
    mine = [json.loads(l) for f in ready.split(",") for l in open(f)]
    # Talk about the tools, when the answer should be about the program.
    clumsy = re.compile(r"\b(the|analysis|by|provided) tools?\b|tool results?|\bdraft\b|provided (information|results|code|by)|user('s)? (question|asked)", re.I)
    mine = [l for l in mine if not clumsy.search(l[-1][1]) or l[-1][1].startswith("I'm ") or l[-1][1].startswith("repX.")]
    system = next(l[0][1] for l in mine if "No file is open" in l[0][1])
    people = exchange(data, system)
    random.Random(1).shuffle(mine)
    random.Random(2).shuffle(people)
    all_ = rows(tok, mine) + rows(tok, people)
    random.Random(3).shuffle(all_)
    back, all_ = all_[:120], all_[120:]
    print(f"{size / 1e6:.1f}M weights to learn; {len(mine):,} sessions and {len(people):,} answers by people; {sum(len(r[0]) for r in all_) / 1e6:.2f}M tokens", flush=True)
    os.makedirs(adapter, exist_ok=True)
    json.dump({"fine_tune_type": "lora", "num_layers": len(model.layers), "lora_parameters": params}, open(os.path.join(adapter, "adapter_config.json"), "w"))

    def batch(part):
        w = next(w for w in WIDTHS if max(len(r[0]) for r in part) <= w)
        x, m = np.zeros((len(part), w), np.int32), np.zeros((len(part), w), np.float32)
        for i, (ids, own) in enumerate(part):
            x[i, : len(ids)], m[i, : len(ids)] = ids, own
        # Only where something is to be learned are the scores of words needed.
        row, col = np.nonzero(m[:, 1:])
        return mx.array(x), mx.array(row), mx.array(col)

    def loss(model, x, row, col):
        h = model.model(x[:, :-1])[row, col]
        s = model.model.embed_tokens.as_linear(h) if model.args.tie_word_embeddings else model.lm_head(h)
        return nn.losses.cross_entropy(s.astype(mx.float32), x[row, col + 1], reduction="mean")

    def batches():
        rng = random.Random(7)
        while True:
            groups, low = [], 0
            for w in WIDTHS:
                g = [r for r in all_ if low < len(r[0]) <= w]
                n = max(1, 2400 // w)
                rng.shuffle(g)
                groups += [g[i : i + n] for i in range(0, len(g) - n + 1, n)]
                low = w
            rng.shuffle(groups)
            yield from groups

    opt = optim.AdamW(learning_rate=1e-4, weight_decay=0.01)
    done, step, path = 0.0, 0, os.path.join(adapter, "state.safetensors")
    if os.path.exists(path):
        kept = dict(mx.load(path))
        done, step = kept.pop("done").item(), int(kept.pop("step").item())
        model.load_weights([(k[2:], v) for k, v in kept.items() if k.startswith("m.")], strict=False)
        opt.init(model.trainable_parameters())
        opt.state = tree_unflatten([(k[2:], v) for k, v in kept.items() if k.startswith("o.")])
        print(f"going on from {done:.2f} hours, step {step}", flush=True)
    grads = nn.value_and_grad(model, loss)

    def save():
        flat = dict(tree_flatten(model.trainable_parameters()))
        mx.save_safetensors(os.path.join(adapter, "adapters.safetensors"), flat)
        whole = {"m." + k: v for k, v in flat.items()} | {"o." + k: v for k, v in tree_flatten(opt.state)}
        mx.save_safetensors(path + ".new.safetensors", whole | {"done": mx.array(done), "step": mx.array(step)})
        os.replace(path + ".new.safetensors", path)

    def check():
        model.eval()
        v = float(np.mean([loss(model, *batch([r])).item() for r in back]))
        model.train()
        return v
    mx.set_cache_limit(2 << 30)
    print(f"before: {check():.4f} on sessions kept back", flush=True)
    start, before, saved, losses, tokens, todo, best = time.time(), done, time.time(), [], 0, batches(), 9.0
    held = None
    while done < hours:
        t = done / hours
        opt.learning_rate = 1.2e-4 * min(1, (step + 1) / 60) * (0.05 + 0.95 * 0.5 * (1 + math.cos(math.pi * t)))
        # Two small batches for each change, for steadier learning.
        for k in range(2):
            x, row, col = batch(next(todo))
            l, g = grads(model, x, row, col)
            held = g if k == 0 else tree_map(lambda a, b: (a + b) / 2, held, g)
            mx.eval(l, held)
            losses.append(l.item())
            tokens += int(x.size)
        g, _ = optim.clip_grad_norm(held, 1.0)
        opt.update(model, g)
        mx.eval(model.trainable_parameters(), opt.state)
        step += 1
        done = before + (time.time() - start) / 3600
        if step % 20 == 0:
            print(f"{done:6.2f} h  step {step}  {tokens / (time.time() - start):.0f} tokens a second  loss {np.mean(losses[-80:]):.4f}  {mx.get_peak_memory() / 1e9:.1f} GB", flush=True)
        if time.time() - saved > 900:
            save()
            saved = time.time()
            now = check()
            print(f"{done:6.2f} h  saved; {now:.4f} on sessions kept back", flush=True)
    save()
    print(f"finished: {check():.4f} on sessions kept back", flush=True)

if __name__ == "__main__":
    if sys.argv[1] == "words":
        words(*sys.argv[2:5])
    elif sys.argv[1] == "chat":
        chat(*sys.argv[2:5])
    else:
        learn(sys.argv[2], sys.argv[3], sys.argv[4], float(sys.argv[5]), sys.argv[6])
