"""Conversations that people wrote, in the form the model speaks.

Three collections, used as published: Dolly (Databricks staff), OpenAssistant
(volunteers) and SQuAD (questions about paragraphs). An answer in the model's own
words begins with <own>, so that repX can say that it isn't from the library.
"""
import glob, gzip, json, os, re

MOST = 1500  # characters in one answer

def tidy(t):
    return re.sub(r"\n{3,}", "\n\n", t.replace("\r", "")).strip()

def plain(t):
    """Nothing in people's words may pass for a mark."""
    return re.sub(r"<([a-z:]+\d*)>", r"(\1)", t)

def one(turns):
    out = [("<bos><chat><nofile><named>", False)]
    for ask, answer in turns:
        out += [("<user>" + plain(tidy(ask)), False), ("<say><own>" + plain(tidy(answer)) + "<end>", True)]
    return out

def dolly(path):
    for l in open(path, encoding="utf-8"):
        r = json.loads(l)
        ask = r["instruction"] + ("\n" + r["context"] if r["context"] else "")
        if len(ask) < 900 and 1 < len(r["response"]) < MOST:
            yield one([(ask, r["response"])])

def assistant(path):
    """The best-rated English answer at each turn."""
    for l in gzip.open(path, "rt", encoding="utf-8"):
        node = json.loads(l).get("prompt")
        turns = []
        while node and node.get("lang") == "en" and len(turns) < 3:
            good = [r for r in node.get("replies", []) if r.get("lang") == "en" and r.get("review_result") is not False]
            if not good or len(node["text"]) > 700:
                break
            a = min(good, key=lambda r: r["rank"] if r.get("rank") is not None else 9)
            if len(a["text"]) > MOST:
                break
            turns.append((node["text"], a["text"]))
            node = next(iter(a.get("replies", [])), None)
        if turns:
            yield one(turns)

def conversations(folder):
    out = []
    for f in glob.glob(os.path.join(folder, "*dolly-15k*.jsonl")):
        out += dolly(f)
    for f in glob.glob(os.path.join(folder, "*oasst2*trees*.gz")):
        out += assistant(f)
    return out
