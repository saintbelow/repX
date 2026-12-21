"""The small vocabulary of actions and marks that the model and repX share.

The model never writes a name, address or claim. It writes marks such as <r1>,
and repX replaces them with what its own analysis found. Actions are single
marks too, so every action the model can write is one repX can carry out.
"""
TOPICS = "network files processes memory crypto debug loading injection persistence input output errors threads structure".split()
RANKS = "largest complex called uncalled recursive dispatchers".split()
COUNTS = "functions imports strings instructions".split()
VIEWS = "read graph hex debug".split()
ROLES = "lead network crypto files naming strings packing threats bugs explain trace emulate research".split()
# Actions, and what may follow each: x = something in the program.
ACTS = {
    "overview": [], "start": [], "identify": [], "findings": [], "names": [], "urls": [], "risky": [], "imports": [], "sections": [],
    "count": ["count"], "find": ["topic"], "read": ["x"], "code": ["x"], "callers": ["x"], "callees": ["x"], "path": ["x", "x"], "text": ["st"],
    "similar": ["x"], "rank": ["rank"], "at": ["x"], "emulate": ["x", "nu*"], "know": ["kb"], "look": [], "library": [], "dig": ["kb"], "name": ["x"], "open": ["x"], "view": ["view"],
    "spawn": ["role", "x*"], "agents": [], "stop": ["ag?"], "wait": [],
}
REFS, ENTS, SUBJECTS = 24, 4, 8
SPECIAL = (
    "<pad> <bos> <chat> <agent> <file> <nofile> <named> <stripped> <user> <goal> <do> <obs> <say> <end>".split()
    + [f"<{k}{i}>" for k, n in (("fn", ENTS), ("im", ENTS), ("ad", ENTS), ("st", ENTS), ("nu", ENTS), ("kb", SUBJECTS), ("ag", 6)) for i in range(1, n + 1)]
    + ["<it>"]
    + [f"<{k}{i}>" for k in ("r", "c", "w") for i in range(1, REFS + 1)]  # a thing, what it does, and why
    + [f"<{a}>" for a in ACTS]
    + [f"<t:{t}>" for t in TOPICS] + [f"<k:{r}>" for r in RANKS] + [f"<q:{c}>" for c in COUNTS] + [f"<v:{v}>" for v in VIEWS] + [f"<role:{r}>" for r in ROLES]
    # What an observation can say.
    + "<none> <one> <few> <many> <hidden> <hi> <mid> <lo> <plain> <up> <down> <ok> <err> <packer> <tool> <lib> <embed> <isfn> <isdata> <good> <nothing> <running> <finished> <odd> <offline>".split()
    # Filled in when an answer is shown: a count, a result, what a reference entry says, an agent's headline.
    + ["<n>", "<val>"] + [f"<s{i}>" for i in range(1, SUBJECTS + 1)] + [f"<g{i}>" for i in range(1, 7)]
)
assert len(SPECIAL) == len(set(SPECIAL))
