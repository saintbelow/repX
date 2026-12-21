#!/usr/bin/env python3
"""Write out ways to ask for things, for crates/repx-assist/examples/harvest.rs.

    python3 tools/slm/questions.py OUT.json

They come from the phrase lists in generate.py. X, Y, N and T stand for what the
question is about.
"""
import json, sys

import generate as g

def many(patterns, n, tail="{||?|?}", lead=g.LEAD):
    out = set()
    for _ in range(n * 6):
        t = g.say(lead + g.pick(patterns) + tail)
        if g.bare(t) not in g.EXAM and 2 < len(t) < 160:
            out.add(t[:1].upper() + t[1:] if g.R.random() < .4 else t)
    return sorted(out)[:: max(1, len(out) // n)][:n]

def main():
    g.R.seed(77)
    ask = {k: many(v, 150) for k, v in g.INTENT.items()}
    ask |= {k: many(v, 300) for k, v in g.ON.items() if k in ("read", "code", "callers", "callees", "name", "open")}
    ask["emulate"] = many(g.EMULATE, 150)
    ask["path"] = many(g.PATH, 150)
    ask["text"] = many([p.replace("S", "T") if "S" in p else p for p in g.TEXT], 120)
    ask["rank"] = {k: many(v, 60) for k, v in g.RANK_WORDS.items()}
    ask["find"] = {}
    for t in g.TOPICS:
        ask["find"][t] = many([g.fill(p, V="{" + "|".join(g.TOPIC_VERBS[t]) + "}", T=g.TOPIC_WORDS[t]) for p in g.FIND], 60)
    ask["lead"] = many(g.LEADER, 80, "")
    ask["what"] = many(g.DEFINE, 200)
    ask["naming"] = ["What does X do? Suggest a better name for it.", "What would you call X?", "Name X.", "Give X a meaningful name", "I can't tell what X is. Any ideas for a name?", "rename X to something useful", "What is X likely called in the original source?", "Figure out what X is and name it", "suggest a name for X", "X needs a proper name", "What library function might X be?", "Look at X and tell me what it should be called"]
    ask["talk"] = [[many(a, 40, "{||?|!|.}", ""), [g.say(g.pick(r)) for _ in range(12)]] for k, (a, r) in g.CHAT.items() if k in ("greet", "thanks", "bye", "orders", "change", "live")]
    ask["subjects"] = [n for v in g.WORLD.values() for n in v] + [e[0] for e in g.KB]
    ask["who"] = many(g.CHAT["who"][0], 80, "{||?|?}", "")
    json.dump(ask, open(sys.argv[1], "w"), ensure_ascii=False)
    print({k: len(v) for k, v in ask.items()})

if __name__ == "__main__":
    main()
