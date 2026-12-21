#!/usr/bin/env python3
"""Train repX's model from nothing, in two stages.

    uv run --with mlx --with numpy --no-project python3 tools/slm/train.py read CORPUS HOURS BASE
    uv run --with mlx --with numpy --no-project python3 tools/slm/train.py teach CORPUS HOURS BASE OUT

`read` learns language from the text that corpus.py prepared, starting from random
numbers. `teach` goes on from there with conversations people wrote and with
repX's own lessons, which generate.py makes as it goes. Needs an Apple silicon Mac.
Both can be stopped and started again.
"""
import glob, json, math, os, struct, sys, time
from multiprocessing import Process, Queue

import mlx.core as mx
import mlx.nn as nn
import mlx.optimizers as optim
from mlx.utils import tree_flatten, tree_map, tree_unflatten
import numpy as np

import generate, talk
from spec import ACTS, SPECIAL
from tokens import Tokens

HERE = os.path.dirname(os.path.abspath(__file__))
DIM, LAYERS, HEADS, INNER = 384, 10, 6, 1056
CONTEXT = 512
WIDTHS, TOKENS = (48, 80, 128, 208, 336, 512), 16_384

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

def feed(queue, merges, part, parts, talks):
    """Make batches of lessons and conversations of similar length, for ever."""
    tok, seed = Tokens(merges), 10_000_000 + part
    pick = np.random.default_rng(part)
    while True:
        pool = []
        for _ in range(6000):
            ids, mine = [], []
            # Two lessons for each conversation: what repX does comes first.
            lesson = generate.example(seed) if seed % 3 else talks[int(pick.integers(len(talks)))]
            for text, own in lesson:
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

def names(model):
    return dict(tree_flatten(model.parameters()))

def corpus(folder):
    """Every array of tokens, with the last of each kept back for testing."""
    parts = [np.load(f, mmap_mode="r") for f in sorted(glob.glob(os.path.join(folder, "*.npy")))]
    keep = 200_000
    return [p[:-keep] for p in parts if len(p) > 3 * keep], [p[-keep:] for p in parts if len(p) > 3 * keep]

def windows(parts, rng, n):
    size = np.array([len(p) for p in parts], float)
    out = np.empty((n, CONTEXT + 1), np.int32)
    for i, k in enumerate(rng.choice(len(parts), n, p=size / size.sum())):
        at = int(rng.integers(0, len(parts[k]) - CONTEXT - 1))
        out[i] = parts[k][at : at + CONTEXT + 1]
    return out

def run(model, hours, batches, rate, path, check, warm=400):
    """Train until the time is up, saving as it goes. `path` keeps the state."""
    opt = optim.AdamW(learning_rate=rate, betas=[0.9, 0.98], weight_decay=0.04)
    done, step = 0.0, 0
    if os.path.exists(path + ".state.npz"):
        kept = dict(mx.load(path + ".state.npz"))
        done, step = kept.pop("done").item(), int(kept.pop("step").item())
        model.load_weights([(k[2:], v) for k, v in kept.items() if k.startswith("m.")])
        opt.init(model.trainable_parameters())
        opt.state = tree_unflatten([(k[2:], v) for k, v in kept.items() if k.startswith("o.")])
        print(f"going on from {done:.2f} hours, step {step}", flush=True)
    grads = nn.value_and_grad(model, loss)
    state = [model.state, opt.state]

    def one(x, m):
        l, g = grads(model, x, m)
        g, _ = optim.clip_grad_norm(g, 1.0)
        opt.update(model, g)
        return l
    one = mx.compile(one, inputs=state, outputs=state)

    def save():
        flat = {"m." + k: v for k, v in tree_flatten(model.parameters())} | {"o." + k: v for k, v in tree_flatten(opt.state)}
        mx.savez(path + ".new.npz", **flat, done=mx.array(done), step=mx.array(step))
        os.replace(path + ".new.npz", path + ".state.npz")
    start, before, saved, losses, tokens = time.time(), done, time.time(), [], 0
    while done < hours:
        x, m = next(batches)
        t = done / hours
        opt.learning_rate = rate * min(1, (step + 1) / warm) * (0.03 + 0.97 * 0.5 * (1 + math.cos(math.pi * t)))
        l = one(mx.array(x), mx.array(m))
        mx.eval(l, state)
        losses.append(l.item())
        step, tokens = step + 1, tokens + x.size
        done = before + (time.time() - start) / 3600
        if step % 200 == 0 or step == 20:
            print(f"{done:6.2f} h  step {step}  {tokens / (time.time() - start) / 1000:.1f}k tokens a second  loss {np.mean(losses[-200:]):.4f}", flush=True)
        if time.time() - saved > 600:
            save()
            saved = time.time()
            print(f"{done:6.2f} h  saved; on text kept back: {check():.4f}", flush=True)
    save()
    print(f"finished at {done:.2f} h; on text kept back: {check():.4f}", flush=True)

def main():
    what, folder, hours, base = sys.argv[1], sys.argv[2], float(sys.argv[3]), sys.argv[4]
    merges = [(bytes.fromhex(a), bytes.fromhex(b)) for a, b in json.load(open(os.path.join(folder, "merges.json")))]
    tok = Tokens(merges)
    mx.random.seed(7)
    model = Model(tok.size)
    mx.eval(model.parameters())
    size = sum(v.size for v in names(model).values())
    print(f"{size / 1e6:.2f} million parameters, {tok.size} tokens", flush=True)
    rng = np.random.default_rng(3)
    if what == "read":
        parts, back = corpus(folder)
        print(f"{sum(map(len, parts)) / 1e6:.0f}M tokens to read", flush=True)
        tests = [windows(back, np.random.default_rng(9), 32) for _ in range(6)]
        rows = TOKENS // CONTEXT
        ones = np.ones((rows, CONTEXT + 1), np.float32)
        def batches():
            while True:
                yield windows(parts, rng, rows), ones
        check = lambda: float(np.mean([loss(model, mx.array(x), mx.ones(x.shape)).item() for x in tests]))
        run(model, hours, batches(), 8e-4, base, check)
        return
    kept = mx.load(base + ".state.npz")
    model.load_weights([(k[2:], v) for k, v in kept.items() if k.startswith("m.")])
    talks = talk.conversations(os.path.dirname(os.path.abspath(folder)) + "/data")
    print(f"{len(talks):,} conversations people wrote", flush=True)
    queue, workers = Queue(60), 6
    makers = [Process(target=feed, args=(queue, merges, i, workers, talks), daemon=True) for i in range(workers)]
    for p in makers:
        p.start()
    def batches():
        while True:
            yield queue.get()
    tests = [queue.get() for _ in range(8)]
    check = lambda: float(np.mean([loss(model, mx.array(x), mx.array(m)).item() for x, m in tests]))
    out = sys.argv[5]
    run(model, hours, batches(), 4e-4, out, check, 100)
    for p in makers:
        p.terminate()
    export(model, merges, out)
    print(f"wrote {out}, {os.path.getsize(out) / 1e6:.1f} MB", flush=True)

if __name__ == "__main__":
    main()
