// Builds the npm packages for a release from the per-target archives:
//
//   node packaging/npm/build.mjs <version> <dir with oqalis-v<version>-<target>.tar.gz> <out dir>
//
// Output: one package per platform holding only the binary, and the `oqalis`
// package whose launcher picks the right one. Publish the platform packages
// first. No package has install scripts.
import { execFileSync } from "node:child_process";
import { chmodSync, cpSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const TARGETS = [
  { target: "aarch64-apple-darwin", os: "darwin", cpu: "arm64" },
  { target: "x86_64-apple-darwin", os: "darwin", cpu: "x64" },
  // The Linux binaries link glibc and libdbus (Secret Service keychain).
  { target: "aarch64-unknown-linux-gnu", os: "linux", cpu: "arm64", libc: "glibc" },
  { target: "x86_64-unknown-linux-gnu", os: "linux", cpu: "x64", libc: "glibc" },
  { target: "x86_64-pc-windows-msvc", os: "win32", cpu: "x64" },
];

const [version, dist, out] = process.argv.slice(2);
if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version ?? "") || !dist || !out) {
  console.error("usage: build.mjs <version> <dist dir> <out dir>");
  process.exit(2);
}

const here = dirname(fileURLToPath(import.meta.url));
const main = JSON.parse(readFileSync(join(here, "oqalis/package.json"), "utf8"));
main.version = version;

for (const t of TARGETS) {
  const archive = join(dist, `oqalis-v${version}-${t.target}.tar.gz`);
  if (!existsSync(archive)) {
    console.error(`missing ${archive}`);
    process.exit(1);
  }
  const name = `@oqalis/cli-${t.os}-${t.cpu}`;
  const dir = join(out, `cli-${t.os}-${t.cpu}`);
  const exe = t.os === "win32" ? "oqalis.exe" : "oqalis";
  mkdirSync(join(dir, "bin"), { recursive: true });
  execFileSync("tar", ["-xzf", archive, "-C", join(dir, "bin"), exe]);
  chmodSync(join(dir, "bin", exe), 0o755);
  const pkg = {
    name,
    version,
    description: `The oqalis binary for ${t.os} ${t.cpu}. Install \`oqalis\` instead.`,
    license: main.license,
    author: main.author,
    homepage: main.homepage,
    repository: main.repository,
    bugs: main.bugs,
    keywords: main.keywords,
    os: [t.os],
    cpu: [t.cpu],
    ...(t.libc ? { libc: [t.libc] } : {}),
    files: [`bin/${exe}`, "README.md", "LICENSE"],
  };
  writeFileSync(join(dir, "package.json"), JSON.stringify(pkg, null, 2) + "\n");
  writeFileSync(
    join(dir, "README.md"),
    `# ${name}\n\nThe prebuilt \`oqalis\` binary for ${t.os} ${t.cpu}. It is installed for you by the\n` +
      "[`oqalis`](https://www.npmjs.com/package/oqalis) package; install that one:\n\n" +
      "```sh\nnpm install -g oqalis\n```\n\n" +
      "Documentation: <https://www.npmjs.com/package/oqalis>. License: Apache-2.0.\n",
  );
  cpSync(join(here, "../../LICENSE"), join(dir, "LICENSE"));
  // Exact versions: the launcher and the binary always come from one release.
  main.optionalDependencies[name] = version;
}

const mainDir = join(out, "oqalis");
cpSync(join(here, "oqalis"), mainDir, { recursive: true });
// One README for every channel, and the licence text in every package.
cpSync(join(here, "../README.md"), join(mainDir, "README.md"));
cpSync(join(here, "../../LICENSE"), join(mainDir, "LICENSE"));
writeFileSync(join(mainDir, "package.json"), JSON.stringify(main, null, 2) + "\n");
