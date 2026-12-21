"""repX's tokenizer: byte pairs learned from repX's own text. The Rust reader in
crates/repx-slm does exactly the same."""
import collections, re

from spec import SPECIAL

SPLIT = re.compile(r"(<[a-z:]+\d*>)")
PIECE = re.compile(r" ?[A-Za-z]+| ?[0-9]| ?[^\sA-Za-z0-9]+|\s+")

def learn(texts, size):
    words = collections.Counter(p for t in texts for part in SPLIT.split(t) if part not in KNOWN for p in PIECE.findall(part))
    seqs = {w: [bytes([b]) for b in w.encode()] for w in words}
    merges = []
    while len(merges) < size - len(SPECIAL) - 256:
        pairs = collections.Counter()
        for w, s in seqs.items():
            for a, b in zip(s, s[1:]):
                pairs[a, b] += words[w]
        if not pairs:
            break
        (a, b), n = max(pairs.items(), key=lambda x: (x[1], x[0]))
        if n < 4:
            break
        merges.append((a, b))
        for w, s in seqs.items():
            if a in s:
                out, i = [], 0
                while i < len(s):
                    if i + 1 < len(s) and s[i] == a and s[i + 1] == b:
                        out.append(a + b)
                        i += 2
                    else:
                        out.append(s[i])
                        i += 1
                seqs[w] = out
    return merges

KNOWN = set(SPECIAL)

class Tokens:
    def __init__(self, merges):
        self.merges = merges
        self.rank = {m: i for i, m in enumerate(merges)}
        self.special = {s: i for i, s in enumerate(SPECIAL)}
        self.words = [bytes([b]) for b in range(256)] + [a + b for a, b in merges]
        self.id = {w: len(SPECIAL) + i for i, w in reversed(list(enumerate(self.words)))}
        self.size = len(SPECIAL) + len(self.words)
        self.cache = {}

    def piece(self, p):
        if p not in self.cache:
            s = [bytes([b]) for b in p.encode()]
            while len(s) > 1:
                r, i = min((self.rank.get((s[i], s[i + 1]), 1 << 30), i) for i in range(len(s) - 1))
                if r == 1 << 30:
                    break
                s[i : i + 2] = [s[i] + s[i + 1]]
            self.cache[p] = [self.id[w] for w in s]
        return self.cache[p]

    def encode(self, text):
        out = []
        for part in SPLIT.split(text):
            if part in self.special:
                out.append(self.special[part])
            else:
                for p in PIECE.findall(part):
                    out += self.piece(p)
        return out

    def decode(self, ids):
        out = b""
        for i in ids:
            out += SPECIAL[i].encode() if i < len(SPECIAL) else self.words[i - len(SPECIAL)]
        return out.decode("utf-8", "replace")
