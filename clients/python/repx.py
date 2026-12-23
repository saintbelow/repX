"""A Python client for repX: every workbench request, through `repx pipe`.

    from repx import Repx
    with Repx("program.bin") as r:
        for f in r.functions():
            print(f["addr"], f["name"])
        print(r.decompile(r.locate("main")))
        r.rename("0x401000", "parse_header")

Any request the GUI makes works as a method: r.call("xrefs", addr="0x401000")
or r.xrefs(addr="0x401000"). Names, comments and types are kept with the file.
No dependencies beyond the standard library; repX must be on PATH (or pass
repx="/path/to/repx").
"""
import json
import subprocess


class RepxError(Exception):
    """A request repX couldn't do; the message says why."""


class Repx:
    def __init__(self, path, repx="repx", arch=None, base=None):
        args = [repx, "pipe", str(path)]
        if arch:
            args += ["--arch", arch]
        if base is not None:
            args += ["--base", hex(base) if isinstance(base, int) else str(base)]
        self._p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self._id = 0

    def call(self, request, /, **params):
        """Send one request and return its reply, raising RepxError for an error."""
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": request, "params": params}
        self._p.stdin.write(json.dumps(msg) + "\n")
        self._p.stdin.flush()
        line = self._p.stdout.readline()
        if not line:
            raise RepxError("repx pipe stopped")
        reply = json.loads(line)
        if "error" in reply:
            raise RepxError(reply["error"]["message"])
        return reply["result"]

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return lambda **params: self.call(name.replace("_", "-"), **params)

    # Shortcuts for what scripts use most.
    def info(self):
        return self.call("info")

    def functions(self, filter=""):
        return self.call("list", what="functions", filter=filter)["rows"]

    def strings(self, filter=""):
        return self.call("list", what="strings", filter=filter)["rows"]

    def imports(self, filter=""):
        return self.call("list", what="imports", filter=filter)["rows"]

    def locate(self, name):
        return self.call("locate", q=name)["addr"]

    def decompile(self, addr):
        f = self.call("function", addr=addr)
        return "\n".join(line["t"] for line in f["pseudo"])

    def rename(self, addr, name):
        return self.call("rename", addr=addr, name=name)

    def comment(self, addr, text):
        return self.call("comment", addr=addr, text=text)

    def classes(self):
        return self.call("classes")["rows"]

    def close(self):
        if self._p.poll() is None:
            self._p.stdin.close()
            self._p.wait(timeout=10)
        self._p.stdout.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
