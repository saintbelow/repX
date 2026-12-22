#!/usr/bin/env node
// Runs the repx binary for this platform, which npm installed as an optional
// dependency. Nothing is downloaded here.
"use strict";
const { spawnSync } = require("node:child_process");

const target = `${process.platform}-${process.arch}`;
const file = process.platform === "win32" ? "repx.exe" : "repx";
let exe;
try {
  exe = require.resolve(`@saintbelow/repx-${target}/${file}`);
} catch {
  console.error(`repx: there is no prebuilt binary for ${target}, or npm skipped optional dependencies.`);
  console.error("Reinstall without --omit=optional, or build from source: https://github.com/saintbelow/repX");
  process.exit(1);
}
const run = spawnSync(exe, process.argv.slice(2), { stdio: "inherit" });
if (run.error) {
  console.error(`repx: ${run.error.message}`);
  process.exit(1);
}
if (run.signal) process.kill(process.pid, run.signal);
process.exit(run.status ?? 1);
