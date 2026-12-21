#!/usr/bin/env python3
"""Build the library that repX looks things up in, offline.

    uv run --with pyarrow --no-project python3 tools/slm/library.py DATA OUT

DATA holds Simple English Wikipedia, its lists of pages and redirects, and the
Reverse Engineering and Information Security sites of Stack Exchange, as
published. Pages are cut to their start; nothing is reworded. The text stays under
its own licence, CC BY-SA, and every page keeps the address it came from.

The file: `REPXLIB1`, a length, a JSON header, then deflated parts.

    names   sorted lines: name in lower case, TAB, page numbers
    terms   sorted: length, word, count, then page number (3 bytes) and weight (1)
    pages   blocks of pages, joined by NUL: title, address, code, text
"""
import collections, glob, gzip, json, math, os, re, struct, sys, zlib

import pyarrow.parquet as pq

from markup import text_of

BLOCK, POSTINGS, LEAST = 120_000, 120, 260
WORD = re.compile(r"[a-z0-9+#]+")
# Places and rocks with one sentence each. Nobody would miss them.
STUB = re.compile(r" is (a|an|one of the) (commune|comune|municipality|village|asteroid|minor planet|county|town|hamlet|river|railway station|unincorporated community|civil parish|census-designated place|main-belt)\b")
DULL = set("a an the of in on at to for by with from and or is are was were be been it its this that as not but he she they his her their which who has have had also can may other one two first many some most more such into than then there when where used use called name after between during about over new".split())

# "The longest river", "the currency of Japan": pairs that name one thing.
ROLES = set("first capital currency author inventor founder president king queen language national creator leader mayor symbol".split())

def pairs(text):
    """Telling words that stand side by side, small words aside."""
    out = set()
    for s in re.split(r"[.!?\n]", text[:1500])[:9]:
        w = [x for x in WORD.findall(s.lower()) if x not in DULL or x == "first"]
        for a, b in zip(w, w[1:]):
            if a in ROLES or b in ROLES or a.endswith("est") and len(a) > 5:
                out.add(stem(a) + "_" + stem(b))
    return out

def stem(w):
    """As library::stem in crates/repx-assist does it."""
    for end in ("ing", "est", "ed", "es", "s"):
        s = w[: -len(end)]
        if w.endswith(end) and len(s) > 2 and not s.endswith("s"):
            return s.rstrip("e")
    return w.rstrip("e") if len(w) > 3 else w

def redirects(data):
    """Other names for a page: WW2 leads to World War II."""
    title = {}
    if not os.path.exists(os.path.join(data, "simplewiki-page.sql.gz")):
        return {}
    row = re.compile(rb"\((\d+),0,'((?:[^'\\]|\\.)*)'")
    clean = lambda b: re.sub(rb"\\(.)", rb"\1", b).decode("utf-8", "replace").replace("_", " ")
    with gzip.open(os.path.join(data, "simplewiki-page.sql.gz")) as f:
        for line in f:
            if line.startswith((b"INSERT", b"(")):
                for m in row.finditer(line):
                    title[int(m[1])] = clean(m[2])
    out = collections.defaultdict(list)
    with gzip.open(os.path.join(data, "simplewiki-redirect.sql.gz")) as f:
        for line in f:
            if line.startswith((b"INSERT", b"(")):
                for m in row.finditer(line):
                    if int(m[1]) in title:
                        out[clean(m[2])].append(title[int(m[1])])
    return out

def cut(text, most):
    """Whole paragraphs or sentences, up to a length."""
    if len(text) <= most:
        return text
    t = text[:most]
    return t[: max(t.rfind(". ") + 1, t.rfind("\n"), most // 2)].rstrip()

def wikipedia(data):
    path = glob.glob(os.path.join(data, "*simple__*.parquet"))[0]
    for r in pq.read_table(path, columns=["title", "text", "url"]).to_pylist():
        t = re.sub(r"\(\s*[;,]?\s*(or\s*)?[;,]?\s*\)", "", r["text"])  # what is left of a pronunciation
        t = re.sub(r"\n(Related pages|References|Other websites|Notes|Gallery|Settlements)\b.*", "", t, flags=re.S)
        t = re.sub(r"[ \t]+", " ", re.sub(r" +([,.;])", r"\1", t)).strip()
        if re.search(r"(may|can|could|might) (also )?(refer to|mean|be):?", t[:160]):
            continue  # a page that only lists others
        if len(t) < LEAST or len(t) < 500 and STUB.search(t[:200]):
            continue
        yield r["title"], r["url"].replace("https://simple.wikipedia.org/wiki/", ""), "", cut(re.sub(r"\n{2,}", "\n", t), 1100 if len(t) < 2500 else 1800 if len(t) < 7000 else 3600)

def exchange(data):
    for site, least in (("reverseengineering", 1), ("security", 5)):
        for path in sorted(glob.glob(os.path.join(data, f"*__{site}.*.parquet"))):
            for r in pq.read_table(path).to_pylist():
                a = max(r["answers"], key=lambda a: (a["pm_score"], a["selected"]))
                if a["pm_score"] < least:
                    continue
                q = text_of(r["question"])
                # Its first real sentence stands in for the title, which isn't in the data.
                title = next((s.strip() for s in re.split(r"(?<=[?])\s|\n", q) if s.strip().endswith("?") and 25 < len(s) < 160), None)
                link = next((m for m in r["metadata"] if "/questions/" in m), "")
                code = re.search(r"(?s)<pre>(.*?)</pre>", a["text"])
                code = cut(text_of(code[1]), 900) if code else ""
                t = text_of(re.sub(r"(?s)<pre>.*?</pre>", " ", a["text"]))
                if title and link and len(t) > 80:
                    yield title, link, code, cut(re.sub(r"\n{2,}", "\n", t), 1500)

def main():
    data, out = sys.argv[1:3]
    pages = sorted(wikipedia(data), key=lambda p: p[0]) + list(exchange(data))
    also, names = redirects(data), collections.defaultdict(list)
    for n, p in enumerate(pages):
        for k in dict.fromkeys(x.lower() for x in [p[0], *also.get(p[0], [])]):
            if "\t" not in k and len(k) < 90:
                names[k].append(n)
    # Words that tell pages apart, and the pages each is most telling for.
    seen, best = collections.Counter(), collections.defaultdict(list)
    per = []
    for title, _, _, text in pages:
        c = collections.Counter(stem(w) for w in WORD.findall(text.lower()) if w not in DULL and len(w) < 24)
        for w in WORD.findall(title.lower()):
            if w not in DULL:
                c[stem(w)] += 6
        for b in pairs(text):
            c[b] += 3
        per.append(c)
        seen.update(c.keys())
    for n, c in enumerate(per):
        long = 0.4 + 0.6 * sum(c.values()) / 120
        for w, k in c.items():
            if seen[w] > 1:
                best[w].append((math.log(1 + len(pages) / seen[w]) * k * 2.2 / (k + 1.2 * long), n))
    terms = bytearray()
    for w in sorted(best):
        top = sorted(best[w], reverse=True)[:POSTINGS]
        b = w.encode()
        terms += bytes([len(b)]) + b + bytes([len(top)])
        for s, n in top:
            terms += struct.pack("<I", n)[:3] + bytes([min(255, int(s * 8))])
    lines = "\n".join(k + "\t" + ",".join(map(str, v[:4])) for k, v in sorted(names.items(), key=lambda x: x[0].encode())).encode()
    blocks, first, now, size = [], [], [], 0
    def close():
        nonlocal now, size
        if now:
            blocks.append(b"\0".join(now))
            now, size = [], 0
    for n, p in enumerate(pages):
        if not now:
            first.append(n)
        b = "\n".join([p[0].replace("\n", " "), p[1], p[2].replace("\0", "").replace("\n", "\r"), p[3].replace("\0", "")]).encode()
        now.append(b)
        size += len(b)
        if size > BLOCK:
            close()
    close()
    def deflate(b):
        c = zlib.compressobj(9, zlib.DEFLATED, -15, 9)
        return c.compress(b) + c.flush()
    parts = [deflate(lines), deflate(bytes(terms))] + [deflate(b) for b in blocks]
    raw = [len(lines), len(terms)] + [len(b) for b in blocks]
    head = json.dumps({"pages": len(pages), "first": first, "sizes": [[len(z), r] for z, r in zip(parts, raw)]}, separators=(",", ":")).encode()
    with open(out, "wb") as f:
        f.write(b"REPXLIB1" + struct.pack("<I", len(head)) + head + b"".join(parts))
    print(f"{len(pages):,} pages, {len(names):,} names, {len(best):,} words: {os.path.getsize(out) / 1e6:.1f} MB "
          f"(names {len(parts[0]) / 1e6:.1f}, words {len(parts[1]) / 1e6:.1f}, text {sum(map(len, parts[2:])) / 1e6:.1f})")

if __name__ == "__main__":
    main()
