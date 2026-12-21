#!/usr/bin/env python3
"""Pack Qwen3, with what it learned about repX, into the file repX runs.

    uv run --with numpy --no-project python3 tools/slm/brain.py QWEN OUT [ADAPTER]

QWEN is the model as published (https://huggingface.co/Qwen/Qwen3-4B, Apache 2.0).
ADAPTER is a folder written by `mlx_lm.lora`. Weights are stored in four bits, and
the table of words, which is also the last layer, in eight.

The file: `REPXBRN1`, a length, a JSON header, then the data, each part at a
multiple of 64 bytes. crates/repx-slm/src/{brain,kernels,vocab}.rs read it.
"""
import json, os, struct, sys, time
from concurrent.futures import ThreadPoolExecutor

import numpy as np

def tensors(folder):
    """Name -> a function that reads it as 32-bit numbers."""
    out = {}
    for f in sorted(os.listdir(folder)):
        if not f.endswith(".safetensors"):
            continue
        path = os.path.join(folder, f)
        with open(path, "rb") as h:
            n = struct.unpack("<Q", h.read(8))[0]
            head = json.loads(h.read(n))
        data = np.memmap(path, np.uint8, "r", 8 + n)
        for name, t in head.items():
            if name == "__metadata__":
                continue
            def read(t=t, data=data):
                a, b = t["data_offsets"]
                raw = np.asarray(data[a:b])
                if t["dtype"] == "BF16":
                    x = (raw.view(np.uint16).astype(np.uint32) << 16).view(np.float32)
                else:
                    x = raw.view({"F16": np.float16, "F32": np.float32}[t["dtype"]]).astype(np.float32)
                return x.reshape(t["shape"])
            out[name] = read
    return out

def pack(w, bits):
    """Blocks of 32 with one scale each, chosen to lose as little as it can."""
    x = w.reshape(-1, 32)
    top = x[np.arange(len(x)), np.abs(x).argmax(1)][:, None]
    low, high = (-8, 7) if bits == 4 else (-127, 127)
    s = top / low if bits == 4 else np.abs(top) / 127
    q = None
    for _ in range(4 if bits == 4 else 1):
        k = np.divide(1, s, out=np.zeros_like(s), where=s != 0)
        q = np.clip(np.round(x * k), low, high)
        # The best scale for these whole numbers.
        near = (q * q).sum(1, keepdims=True)
        s = np.divide((x * q).sum(1, keepdims=True), near, out=np.zeros_like(s), where=near != 0)
    s = s.astype("<f4").view(np.uint8).reshape(-1, 4)
    if bits == 4:
        u = (q + 8).astype(np.uint8)
        q = u[:, :16] | u[:, 16:] << 4
    else:
        q = q.astype(np.int8).view(np.uint8)
    return np.concatenate([s, q], 1).tobytes()

def alphabet():
    """How the tokenizer file writes bytes as letters, the other way round."""
    keep = [*range(33, 127), *range(161, 173), *range(174, 256)]
    out, n = {chr(b): b for b in keep}, 0
    for b in range(256):
        if b not in keep:
            out[chr(256 + n)] = b
            n += 1
    return out

def main():
    folder, out = sys.argv[1:3]
    adapter = sys.argv[3] if len(sys.argv) > 3 else None
    c = json.load(open(os.path.join(folder, "config.json")))
    t, start = tensors(folder), time.time()
    lora, scale = {}, 0
    if adapter:
        lora = tensors(adapter)
        scale = json.load(open(os.path.join(adapter, "adapter_config.json")))["lora_parameters"]["scale"]
    def weight(name):
        w = t[name + ".weight"]()
        if name + ".lora_a" in lora:
            w = w + scale * (lora[name + ".lora_a"]() @ lora[name + ".lora_b"]()).T
        return w
    j = json.load(open(os.path.join(folder, "tokenizer.json")))
    letters, vocab = alphabet(), j["model"]["vocab"]
    names = sorted(vocab, key=vocab.get)
    assert [vocab[n] for n in names] == list(range(len(names)))
    words = b"".join(struct.pack("<H", len(n)) + bytes(letters[x] for x in n) for n in names)
    pairs = [m if isinstance(m, list) else m.split(" ") for m in j["model"]["merges"]]
    joins = b"".join(struct.pack("<3I", vocab[a], vocab[b], vocab[a + b]) for a, b in pairs)
    todo = [("words", "raw", lambda: (1, len(words), words)), ("joins", "raw", lambda: (1, len(joins), joins))]
    def matrix(short, name, bits):
        todo.append((short, f"q{bits}", lambda: (lambda w: (*w.shape, pack(w, bits)))(weight(name))))
    def floats(short, name):
        todo.append((short, "f32", lambda: (lambda w: (1, len(w), w.astype("<f4").tobytes()))(t[name + ".weight"]())))
    matrix("embed", "model.embed_tokens", 8)
    floats("norm", "model.norm")
    for i in range(c["num_hidden_layers"]):
        p = f"model.layers.{i}."
        for short, name in (("q", "self_attn.q_proj"), ("k", "self_attn.k_proj"), ("v", "self_attn.v_proj"), ("o", "self_attn.o_proj"),
                            ("up", "mlp.up_proj"), ("gate", "mlp.gate_proj"), ("down", "mlp.down_proj")):
            matrix(f"{i}.{short}", p + name, 4)
        for short, name in (("n1", "input_layernorm"), ("n2", "post_attention_layernorm"), ("qn", "self_attn.q_norm"), ("kn", "self_attn.k_norm")):
            floats(f"{i}.{short}", p + name)
    where, at = {}, 0
    with open(out + ".data", "wb") as f, ThreadPoolExecutor(6) as pool:
        for (short, kind, _), (rows, cols, data) in zip(todo, pool.map(lambda x: x[2](), todo)):
            where[short] = [kind, rows, cols, at]
            f.write(data + bytes(-len(data) % 64))
            at += len(data) + -len(data) % 64
    head = json.dumps({
        "name": "Qwen3 4B, fine-tuned for repX" if adapter else "Qwen3 4B", "from": "https://huggingface.co/Qwen/Qwen3-4B", "licence": "Apache-2.0",
        "dim": c["hidden_size"], "layers": c["num_hidden_layers"], "heads": c["num_attention_heads"], "kv": c["num_key_value_heads"],
        "head": c["head_dim"], "inner": c["intermediate_size"], "theta": int(c["rope_theta"]),
        "marks": [[a["content"], a["id"]] for a in j["added_tokens"]], "tensors": where}, separators=(",", ":")).encode()
    with open(out, "wb") as f:
        start_ = b"REPXBRN1" + struct.pack("<I", len(head)) + head
        f.write(start_ + bytes(-len(start_) % 64))
        with open(out + ".data", "rb") as d:
            while b := d.read(1 << 24):
                f.write(b)
    os.remove(out + ".data")
    print(f"{out}: {os.path.getsize(out) / 1e9:.2f} GB in {time.time() - start:.0f} s")

if __name__ == "__main__":
    main()
