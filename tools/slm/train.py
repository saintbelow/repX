#!/usr/bin/env python3
"""Train repX's built-in model from nothing, on examples made as it goes.

    uv run --with mlx --with numpy --no-project python3 tools/slm/train.py MINUTES [OUT]

Needs an Apple silicon Mac. No data is read from anywhere else: generate.py
writes every example, and knowledge/ supplies words for the tokenizer.
"""
import json, math, os, struct, sys, time
from multiprocessing import Pool, Process, Queue

import mlx.core as mx
import mlx.nn as nn
import mlx.optimizers as optim
from mlx.utils import tree_flatten, tree_map
import numpy as np

import generate
from spec import ACTS, SPECIAL
from tokens import Tokens, learn

HERE = os.path.dirname(os.path.abspath(__file__))
DIM, LAYERS, HEADS, INNER, VOCAB = 256, 6, 8, 704, 2304
WIDTHS, TOKENS = (48, 80, 128, 208, 336), 16_128

class Block(nn.Module):
    def __init__(self):
        super().__init__()
        self.q, self.k, self.v, self.o = (nn.Linear(DIM, DIM, bias=False) for _ in range(4))
        self.up, self.gate, self.down = nn.Linear(DIM, INNER, bias=False), nn.Linear(DIM, INNER, bias=False), nn.Linear(INNER, DIM, bias=False)
        self.n1, self.n2 = nn.RMSNorm(DIM, eps=1e-6), nn.RMSNorm(DIM, eps=1e-6)

    def __call__(self, x, mask):
        B, T, _ = x.shape
        h = self.n1(x)
        q, k, v = (f(h).reshape(B, T, HEADS, -1).transpose(0, 2, 1, 3) for f in (self.q, self.k, self.v))
        q, k = (mx.fast.rope(t, DIM // HEADS, traditional=True, base=10000.0, scale=1.0, offset=0) for t in (q, k))
        a = mx.fast.scaled_dot_product_attention(q, k, v, scale=(DIM // HEADS) ** -0.5, mask=mask)
        x = x + self.o(a.transpose(0, 2, 1, 3).reshape(B, T, DIM))
        h = self.n2(x)
        return x + self.down(nn.silu(self.gate(h)) * self.up(h))

class Model(nn.Module):
    def __init__(self, vocab):
        super().__init__()
        self.embed = nn.Embedding(vocab, DIM)
        self.blocks = [Block() for _ in range(LAYERS)]
        self.norm = nn.RMSNorm(DIM, eps=1e-6)

    def __call__(self, ids):
        mask = nn.MultiHeadAttention.create_additive_causal_mask(ids.shape[1]).astype(self.embed.weight.dtype)
        x = self.embed(ids)
        for b in self.blocks:
            x = b(x, mask)
        return self.embed.as_linear(self.norm(x))

def vocabulary():
    with Pool() as pool:
        texts = ["".join(t for t, _ in e) for e in pool.imap(generate.example, range(60_000), chunksize=1000)]
    for f in ("languages.txt", "topics.txt"):
        texts += [open(os.path.join(HERE, "..", "..", "knowledge", f), encoding="utf-8").read()] * 3
    return learn(texts, VOCAB)

def feed(queue, merges, part, parts):
    """Make batches of examples of similar length, for ever."""
    tok, seed = Tokens(merges), 10_000_000 + part
    while True:
        pool = []
        for _ in range(6000):
            ids, mine = [], []
            for text, own in generate.example(seed):
                e = tok.encode(text)
                ids += e
                mine += [1.0 if own else 0.06] * len(e)
            seed += parts
            if len(ids) <= WIDTHS[-1]:
                pool.append((ids, mine))
        # A few fixed shapes, so the trainer compiles once for each.
        batches = []
        for low, w in zip((0, *WIDTHS), WIDTHS):
            group, n = [p for p in pool if low < len(p[0]) <= w], TOKENS // w
            for at in range(0, len(group) - n + 1, n):
                x, m = np.zeros((n, w), np.int32), np.zeros((n, w), np.float32)
                for i, (a, b) in enumerate(group[at : at + n]):
                    x[i, : len(a)], m[i, : len(b)] = a, b
                batches.append((x, m))
        np.random.default_rng(seed).shuffle(batches)
        for b in batches:
            queue.put(b)

def loss(model, x, m):
    # Compute in half precision; keep the weights and the sum in full.
    full = model.parameters()
    model.update(tree_map(lambda p: p.astype(mx.bfloat16), full))
    ce = nn.losses.cross_entropy(model(x[:, :-1]).astype(mx.float32), x[:, 1:])
    model.update(full)
    return (ce * m[:, 1:]).sum() / m[:, 1:].sum()

def export(model, merges, path):
    """Rows of signed bytes with a scale each, after a JSON header."""
    tensors, blob = [], b""
    names = {"embed": model.embed.weight, "norm": model.norm.weight}
    for i, b in enumerate(model.blocks):
        for n in ("q", "k", "v", "o", "up", "gate", "down"):
            names[f"{i}.{n}"] = getattr(b, n).weight
        names[f"{i}.n1"], names[f"{i}.n2"] = b.n1.weight, b.n2.weight
    for n, w in names.items():
        w = np.array(w.astype(mx.float32))
        if w.ndim == 1:
            blob += w.astype("<f4").tobytes()
            tensors.append([n, "f32", [w.shape[0]]])
        else:
            scale = np.maximum(np.abs(w).max(1, keepdims=True), 1e-9) / 127
            blob += scale.astype("<f4").tobytes() + np.round(w / scale).astype(np.int8).tobytes()
            tensors.append([n, "i8", list(w.shape)])
    head = json.dumps({"dim": DIM, "layers": LAYERS, "heads": HEADS, "inner": INNER, "special": SPECIAL, "acts": ACTS,
                       "merges": [[a.hex(), b.hex()] for a, b in merges], "tensors": tensors}, separators=(",", ":")).encode()
    with open(path, "wb") as f:
        f.write(b"REPXSLM1" + struct.pack("<I", len(head)) + head + blob)

def main():
    minutes, out = float(sys.argv[1]), sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "..", "..", "crates", "repx-slm", "model", "repx.slm")
    merges = vocabulary()
    tok = Tokens(merges)
    mx.random.seed(7)
    model = Model(tok.size)
    mx.eval(model.parameters())
    size = sum(v.size for _, v in tree_flatten(model.parameters()))
    print(f"{size / 1e6:.2f} million parameters, {tok.size} tokens", flush=True)
    queue, workers = Queue(60), 5
    makers = [Process(target=feed, args=(queue, merges, i, workers), daemon=True) for i in range(workers)]
    for p in makers:
        p.start()
    opt = optim.AdamW(learning_rate=1e-3, betas=[0.9, 0.98], weight_decay=0.02)
    step_fn = nn.value_and_grad(model, loss)
    state = [model.state, opt.state]

    def one(x, m):
        l, g = step_fn(model, x, m)
        g, _ = optim.clip_grad_norm(g, 1.0)
        opt.update(model, g)
        return l
    one = mx.compile(one, inputs=state, outputs=state)
    start, step, seen, losses = time.time(), 0, 0, []
    while (t := (time.time() - start) / (minutes * 60)) < 1:
        x, m = queue.get()
        opt.learning_rate = 1.2e-3 * min(1, (step + 1) / 200) * (0.03 + 0.97 * 0.5 * (1 + math.cos(math.pi * t)))
        l = one(mx.array(x), mx.array(m))
        mx.eval(l, state)
        losses.append(l.item())
        step, seen = step + 1, seen + x.shape[0]
        if step in (50, 100) or step % 250 == 0:
            print(f"{(time.time() - start) / 60:5.1f} min  step {step}  {seen / 1000:.0f}k examples  loss {np.mean(losses[-250:]):.4f}", flush=True)
    for p in makers:
        p.terminate()
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    export(model, merges, out)
    print(f"wrote {out}, {os.path.getsize(out) / 1e6:.1f} MB", flush=True)

if __name__ == "__main__":
    main()
