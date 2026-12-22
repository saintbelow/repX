#!/usr/bin/env python3
"""Check the Markdown: links resolve, code blocks name a language, headings
nest, lines fit, and commands shown for repx exist. Run from anywhere."""
import os, re, subprocess, sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
os.chdir(ROOT)
files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "*.md"], capture_output=True, text=True, check=True).stdout.split()
help_text = open("crates/repx-cli/src/main.rs", encoding="utf-8").read()
commands = set(re.findall(r'^ {8}"([a-z]+)"', help_text, re.M)) | set(re.findall(r'\| "([a-z]+)"', help_text))
bad = []
for f in files:
    lines = open(f, encoding="utf-8").read().split("\n")
    # A file that opens with an HTML title block, as a README's banner does,
    # has its first-level heading there.
    level, fence = (1 if lines and lines[0].startswith("<") else 0), None
    for n, line in enumerate(lines, 1):
        say = lambda m: bad.append(f"{f}:{n}: {m}")
        if line != line.rstrip():
            say("trailing space")
        if line.startswith("```"):
            if fence is None:
                fence = line[3:].strip()
                if not fence:
                    say("code block without a language")
            else:
                fence = None
            continue
        if fence == "bash":
            m = re.match(r"\s*repx ([a-z]+)", line)
            if m and m[1] not in commands:
                say(f"no such command: repx {m[1]}")
        if fence is not None:
            continue
        h = re.match(r"(#+) ", line)
        if h:
            if len(h[1]) > level + 1:
                say("heading level skipped")
            level = len(h[1])
        if len(line) > 100 and not line.startswith("|") and "](" not in line:
            say(f"{len(line)} characters")
        for target in re.findall(r"\]\(([^)#]+)[^)]*\)", line):
            if not re.match(r"https?:", target) and not os.path.exists(os.path.join(os.path.dirname(f), target)):
                say(f"broken link: {target}")
    if fence is not None:
        bad.append(f"{f}: code block never closed")
print("\n".join(bad) or f"{len(files)} files, no problems")
sys.exit(bool(bad))
