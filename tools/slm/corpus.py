#!/usr/bin/env python3
"""Turn downloaded text into tokens for train.py.

    uv run --with pyarrow --with numpy --no-project python3 tools/slm/corpus.py DATA OUT

DATA holds the files as published: Wikipedia, FineWeb-Edu, Stack Exchange, SQuAD,
Dolly and OpenAssistant (docs/MODEL.md lists them with their licences). All of it
was written by people. Nothing is reworded; only markup is removed, and long
pages are cut so that more of them fit.

OUT receives `merges.json`, the vocabulary, and one array of tokens per part.
"""
import collections, glob, gzip, heapq, html, json, os, random, re, sys, time
from multiprocessing import Pool

import numpy as np

from spec import SPECIAL
from tokens import PIECE, SPLIT, Tokens

VOCAB = 8192
# Most characters taken from each kind, and from one page of it.
SHARE = {"simple": (400e6, 5000), "en": (1000e6, 5000), "fineweb": (1300e6, 6000), "stack": (650e6, 3500)}
PART = 4000  # documents handled at once

def text_of(markup):
    """A post without its markup. Code keeps its line breaks."""
    t = re.sub(r"(?s)<(script|style).*?</\1>", "", markup)
    t = re.sub(r"</(p|pre|li|h\d|blockquote)>|<br ?/?>", "\n", t)
    t = html.unescape(re.sub(r"<[^<>]{1,300}>", "", t))
    return re.sub(r"\n{3,}", "\n\n", t).strip()

def kind_of(path):
    name = os.path.basename(path)
    return "simple" if ".simple" in name else "en" if ".en_" in name else "fineweb" if "fineweb" in name else "stack"

def documents(path, most):
    import pyarrow.parquet as pq
    kind, taken = kind_of(path), 0
    page = SHARE[kind][1]
    columns = {"stack": ["question", "answers"], "fineweb": ["text"]}.get(kind, ["title", "text"])
    for batch in pq.ParquetFile(path).iter_batches(batch_size=512, columns=columns):
        for r in batch.to_pylist():
            if kind == "stack":
                good = max(r["answers"], key=lambda a: (a["selected"], a["pm_score"]), default=None)
                if not good:
                    continue
                t = "Question: " + text_of(r["question"])[:1500] + "\nAnswer: " + text_of(good["text"])
            elif kind == "fineweb":
                t = r["text"]
            else:
                t = r["title"] + "\n" + r["text"]
            t = t[:page]
            if len(t) > 120:
                taken += len(t)
                yield t
            if taken > most:
                return

def plan(data):
    files = sorted(glob.glob(os.path.join(data, "*.parquet")))
    files = [f for f in files if "squad" not in f]
    many = collections.Counter(kind_of(f) for f in files)
    return [(f, SHARE[kind_of(f)][0] / many[kind_of(f)]) for f in files]

# ---- vocabulary ----

def count(job):
    path, most = job
    words = collections.Counter()
    for t in documents(path, most):
        words.update(PIECE.findall(t))
    return collections.Counter({w: n for w, n in words.items() if n > 1 and len(w) < 30})

def learn(words, size):
    """Byte pairs, as tokens.learn finds them, for a vocabulary this large."""
    seqs = [[bytes([b]) for b in w.encode()] for w in words]
    counts = list(words.values())
    pairs, where = collections.Counter(), collections.defaultdict(set)
    for i, s in enumerate(seqs):
        for p in zip(s, s[1:]):
            pairs[p] += counts[i]
            where[p].add(i)
    heap = [(-n, p) for p, n in pairs.items()]
    heapq.heapify(heap)
    merges = []
    while len(merges) < size and heap:
        n, p = heapq.heappop(heap)
        if pairs.get(p, 0) != -n:  # out of date
            if pairs.get(p, 0) > 0:
                heapq.heappush(heap, (-pairs[p], p))
            continue
        merges.append(p)
        (a, b), touched = p, set()
        for i in where.pop(p, ()):
            s, out, k = seqs[i], [], 0
            for q in zip(s, s[1:]):
                pairs[q] -= counts[i]
                touched.add(q)
            while k < len(s):
                if k + 1 < len(s) and s[k] == a and s[k + 1] == b:
                    out.append(a + b)
                    k += 2
                else:
                    out.append(s[k])
                    k += 1
            seqs[i] = out
            for q in zip(out, out[1:]):
                pairs[q] += counts[i]
                where[q].add(i)
                touched.add(q)
        pairs.pop(p, None)
        for q in touched:
            if pairs.get(q, 0) > 0:
                heapq.heappush(heap, (-pairs[q], q))
    return merges

# ---- tokens ----

def begin(merges):
    global TOK
    TOK = Tokens(merges)

def plain(text):
    """Tokens of ordinary text. Something that looks like a mark stays text."""
    out = []
    for p in PIECE.findall(text):
        out += TOK.piece(p)
    return out

def encode(job):
    path, most, out = job
    bos, end, ids, n = TOK.special["<bos>"], TOK.special["<end>"], [], 0
    parts = []
    for t in documents(path, most):
        ids += [bos] + plain(t) + [end]
        n += 1
        if len(ids) > 4_000_000:
            parts.append(np.array(ids, np.uint16))
            ids = []
    parts.append(np.array(ids, np.uint16))
    all_ = np.concatenate(parts)
    np.save(out, all_)
    return f"{os.path.basename(out)}: {n:,} pages, {len(all_) / 1e6:.1f}M tokens"

def main():
    data, out = sys.argv[1:3]
    os.makedirs(out, exist_ok=True)
    jobs, start = plan(data), time.time()
    said = lambda t: print(f"{(time.time() - start) / 60:4.1f} min  {t}", flush=True)
    path = os.path.join(out, "merges.json")
    with Pool(8) as pool:
        if not os.path.exists(path):
            words = collections.Counter()
            # A tenth of everything is plenty to choose a vocabulary from.
            for c in pool.imap_unordered(count, [(f, m / 10) for f, m in jobs]):
                words.update(c)
            import generate
            for t in pool.imap(generate.example, range(40_000), chunksize=1000):
                for text, _ in t:
                    for part in SPLIT.split(text):
                        words.update({p: 40 for p in PIECE.findall(part)} if part not in SPECIAL else {})
            words = dict(words.most_common(300_000))
            said(f"{len(words):,} different words")
            merges = learn(words, VOCAB - len(SPECIAL) - 256)
            json.dump([[a.hex(), b.hex()] for a, b in merges], open(path, "w"))
            said(f"{len(merges):,} joins")
    merges = [(bytes.fromhex(a), bytes.fromhex(b)) for a, b in json.load(open(path))]
    todo = [(f, m, os.path.join(out, os.path.basename(f).replace(".parquet", ".npy"))) for f, m in jobs]
    todo = [t for t in todo if not os.path.exists(t[2])]
    with Pool(8, begin, (merges,)) as pool:
        for line in pool.imap_unordered(encode, sorted(todo, key=lambda t: -t[1])):
            said(line)
    total = sum(np.load(f, mmap_mode="r").shape[0] for f in glob.glob(os.path.join(out, "*.npy")))
    said(f"{total / 1e6:.0f}M tokens in all")

if __name__ == "__main__":
    main()
