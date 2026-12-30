#!/usr/bin/env node
// Starts the native `oqalis` binary that npm installed for this platform (one of
// the optional @oqalis/cli-* packages). There is no install script: nothing is
// downloaded or executed at install time.
"use strict";

const { spawn } = require("node:child_process");

const PACKAGES = {
  "darwin arm64": "@oqalis/cli-darwin-arm64",
  "darwin x64": "@oqalis/cli-darwin-x64",
  "linux arm64": "@oqalis/cli-linux-arm64",
  "linux x64": "@oqalis/cli-linux-x64",
  "win32 x64": "@oqalis/cli-win32-x64",
};

const name = PACKAGES[`${process.platform} ${process.arch}`];
if (!name) {
  console.error(`oqalis: no prebuilt binary for ${process.platform} ${process.arch}`);
  process.exit(1);
}

let binary;
try {
  binary = require.resolve(`${name}/bin/oqalis${process.platform === "win32" ? ".exe" : ""}`);
} catch {
  console.error(
    `oqalis: the package ${name} is not installed. Reinstall without --omit=optional / --no-optional.`,
  );
  process.exit(1);
}

// The binary runs as a child of this launcher, which passes on what a
// supervisor or `docker stop` sends it, so `oqalis run -- app` stops when
// asked, and ends the way the binary did.
const child = spawn(binary, process.argv.slice(2), { stdio: "inherit" });
// Ctrl-C and Ctrl-\ reach the child from the terminal already (same process
// group); passing them on would deliver them twice. The launcher only has to
// outlive them.
const fromTerminal = ["SIGINT", "SIGQUIT"];
const forwarded = ["SIGTERM", "SIGHUP", "SIGUSR1", "SIGUSR2"];
for (const signal of fromTerminal) {
  process.on(signal, () => {
    if (!process.stdin.isTTY) child.kill(signal);
  });
}
for (const signal of forwarded) {
  process.on(signal, () => {
    try {
      child.kill(signal);
    } catch {
      // The child already ended.
    }
  });
}
child.on("error", (error) => {
  console.error(`oqalis: cannot start ${binary}: ${error.message}`);
  process.exit(1);
});
child.on("exit", (code, signal) => {
  if (signal) {
    // Die the same way the binary did, so the caller sees the signal. Node
    // ignores some signals; then a failing status has to do.
    for (const s of [...fromTerminal, ...forwarded]) process.removeAllListeners(s);
    process.kill(process.pid, signal);
    setTimeout(() => process.exit(1), 50);
    return;
  }
  process.exit(code ?? 1);
});
