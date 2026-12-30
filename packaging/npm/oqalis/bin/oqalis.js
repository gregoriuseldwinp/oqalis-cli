#!/usr/bin/env node
// Starts the native `oqalis` binary that npm installed for this platform (one of
// the optional @oqalis/cli-* packages). There is no install script: nothing is
// downloaded or executed at install time.
"use strict";

const { spawnSync } = require("node:child_process");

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

const result = spawnSync(binary, process.argv.slice(2), { stdio: "inherit" });
if (result.error) {
  console.error(`oqalis: cannot start ${binary}: ${result.error.message}`);
  process.exit(1);
}
if (result.signal) {
  // Die the same way the binary did, so the caller sees the signal.
  process.kill(process.pid, result.signal);
}
process.exit(result.status ?? 1);
