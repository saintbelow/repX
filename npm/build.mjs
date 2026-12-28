// Assemble the npm packages from release binaries.
//
//   node npm/build.mjs VERSION DIST OUT
//
// DIST/<rust target>/ holds each binary. OUT gets one package per platform and
// the `@saintbelow/repx` package that depends on them. Only platforms present
// in DIST are built; --all makes a missing one an error.
import { chmodSync, cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const TARGETS = {
  "aarch64-apple-darwin": ["darwin", "arm64"],
  "x86_64-apple-darwin": ["darwin", "x64"],
  "aarch64-unknown-linux-musl": ["linux", "arm64"],
  "x86_64-unknown-linux-musl": ["linux", "x64"],
  "x86_64-pc-windows-msvc": ["win32", "x64"],
};
const args = process.argv.slice(2).filter((a) => a !== "--all");
const all = process.argv.includes("--all");
const [version, dist, out] = args;
if (!/^\d+\.\d+\.\d+(-[\w.]+)?$/.test(version || "") || !dist || !out) {
  console.error("usage: node npm/build.mjs VERSION DIST OUT [--all]");
  process.exit(2);
}
const here = dirname(fileURLToPath(import.meta.url));
const common = {
  version,
  license: "SEE LICENSE IN LICENSE", // MITNC-1.1, which npm has no name for
  author: "Rishi Saha",
  homepage: "https://github.com/saintbelow/repX",
  repository: { type: "git", url: "git+https://github.com/saintbelow/repX.git" },
};
const write = (dir, pkg) => writeFileSync(join(dir, "package.json"), JSON.stringify(pkg, null, 2) + "\n");

rmSync(out, { recursive: true, force: true });
const built = {};
for (const [target, [os, cpu]] of Object.entries(TARGETS)) {
  const file = os === "win32" ? "repx.exe" : "repx";
  const binary = join(dist, target, file);
  if (!existsSync(binary)) {
    if (all) throw new Error(`missing ${binary}`);
    continue;
  }
  const name = `@saintbelow/repx-${os}-${cpu}`;
  const dir = join(out, `repx-${os}-${cpu}`);
  mkdirSync(dir, { recursive: true });
  cpSync(binary, join(dir, file));
  chmodSync(join(dir, file), 0o755);
  cpSync(join(here, "..", "LICENSE"), join(dir, "LICENSE"));
  writeFileSync(join(dir, "README.md"), `# ${name}\n\nThe ${os} ${cpu} binary for [repx](https://www.npmjs.com/package/@saintbelow/repx). Install that package instead.\n`);
  write(dir, { name, description: `repx binary for ${os} ${cpu}`, ...common, os: [os], cpu: [cpu], files: [file], preferUnplugged: true });
  built[name] = version;
}
if (!Object.keys(built).length) throw new Error(`no binaries in ${dist}`);
const main = join(out, "repx");
mkdirSync(main, { recursive: true });
cpSync(join(here, "repx"), main, { recursive: true });
cpSync(join(here, "..", "LICENSE"), join(main, "LICENSE"));
write(main, {
  name: "@saintbelow/repx",
  description: "Reverse engineering for programs, libraries and object files: disassembler, decompiler, GUI and TUI",
  ...common,
  keywords: ["reverse-engineering", "disassembler", "decompiler", "binary-analysis", "elf", "pe", "mach-o", "cli", "tui"],
  bin: { repx: "bin/repx.js" },
  files: ["bin"],
  engines: { node: ">=18" },
  optionalDependencies: built,
});
console.log(["@saintbelow/repx", ...Object.keys(built)].map((n) => `${n}@${version}`).join("\n"));
