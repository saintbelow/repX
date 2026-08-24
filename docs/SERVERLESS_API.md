# repX — Serverless API & the rsaha.tech bridge

How the public site (`rsaha.tech`) runs real repX analysis without a server, and
how the same artifact powers a callable HTTP API.

## The idea

`repx-core::triage(bytes) -> Triage` is pure computation with **no OS or I/O
dependency** — it reads header bytes and never executes the input. That makes it
a perfect fit for WebAssembly: compile it once, run it anywhere JavaScript runs.

```
repx-core  ──wasm-pack──▶  @saintbelow/repx-wasm  ──┬─▶ browser (client-side triage)
(triage)     (repx-wasm)      triage_json(bytes)     └─▶ Vercel Edge fn (HTTP API)
```

Both consumers call the **same** `triage_json` export, so the browser demo and the
API can never drift apart.

## The artifact — `@saintbelow/repx-wasm`

Built by `crates/repx-wasm` (a `wasm-bindgen` wrapper over `repx-core`) and
published by `.github/workflows/wasm.yml`:

```bash
wasm-pack build crates/repx-wasm --target web --release --scope saintbelow
```

Exports:

| Export | Signature | Notes |
|---|---|---|
| `triage_json(data)` | `(Uint8Array) → string` | JSON triage report (schema below). |
| `version()` | `() → string` | repX crate version the module was built from. |

On `wasm32` there is no hand-written assembly kernel, so the content hash uses
`repx-asm`'s portable Rust FNV-1a reference. It is **bit-identical** to the native
AArch64/x86-64 backends — the workspace cross-check tests guarantee it (verified:
`/bin/ls` hashes to `0x4a7ce9d5124245e6` under both native asm and WASM).

### Response schema

```jsonc
{
  "size": 154624,                       // bytes
  "format": "Mach-O universal (fat)",   // container/executable format
  "arch": "x86-64",                     // primary architecture (Display form)
  "wordSize": "64-bit",
  "endianness": "little",
  "slices": ["x86-64", "aarch64"],      // per-slice archs for fat binaries; else []
  "entropy": 3.138,                     // Shannon bits/byte
  "entropyLabel": "low (text/tables/padding?)",
  "contentHash": "0x4a7ce9d5124245e6",  // FNV-1a-64, hex (u64 → string for JS safety)
  "hashBackend": "portable Rust reference",
  "magic": "ca fe ba be 00 00 00 02 …", // leading magic bytes
  "notes": ["2 sub-architecture slice(s)", "…"]
}
```

## Consumption on rsaha.tech

**1. In-browser (private, static).** `/projects/repx` (also `repx.rsaha.tech`)
lazy-loads the module and runs triage entirely in the browser — the analyzed file
**never leaves the user's machine**, which matches repX's "untrusted input stays
data" boundary. No server, no upload, no cost.

**2. Edge API.** `POST /api/repx/triage` (exposed at `api.rsaha.tech/repx/triage`
via the site's subdomain rewrite) runs the same WASM in a Vercel Edge function:

```bash
curl --data-binary @/bin/ls https://api.rsaha.tech/repx/triage
# → the JSON above
```

- Body: raw bytes (`application/octet-stream`). Response: `application/json`,
  `Cache-Control: no-store`.
- Bounded by Vercel's request-body limit (~4.5 MB) and a small guard in the route.
- Stateless: nothing is written or logged; the bytes live only for the request.

## Boundaries

- Triage is **header-only** and never executes the target — safe on untrusted input.
- WASM caps what's feasible in-browser/at-edge. Heavier work (disassembly, dynamic
  analysis) is out of scope here and would run as a native job — see below.

## Future — native compute path

For analyses too heavy for WASM, a `workflow_dispatch` on `saintbelow/repX` can run
the real native `repx` binary on a runner and return artifacts. Deferred; the WASM
triage path covers first-pass classification, which is the common case.
