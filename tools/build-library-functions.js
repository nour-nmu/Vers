#!/usr/bin/env node
// Rebuild library-functions.tsv.gz: which functions each release of a library contains.
//
//   npm install --prefix /tmp/tools acorn@8 acorn-walk@8 esbuild pacote semver
//   NODE_PATH=/tmp/tools/node_modules tools/build-library-functions.js <work folder> [technology ...]
//
// Reads tools/libraries.tsv, downloads each release from npm without running anything from it,
// packs it as a website would, and keeps the prints of its functions (see bundle-detect.js).
// Results are kept in the work folder, so that a second run only adds what is new. The run
// ends by writing library-functions.tsv.gz. Run it again regularly: a release that is missing
// looks like the ones beside it.
"use strict";

const fs = require("fs");
const path = require("path");
const zlib = require("zlib");
const esbuild = require("esbuild");
const pacote = require("pacote");
const semver = require("semver");
const { functionPrints } = require("../bundle-detect.js");

const MAX_RELEASES = 300; // the newest ones of each package
const PARALLEL = 6;
const KEEP = 12; // prints with the same releases say the same, so this many are enough

const root = path.join(__dirname, "..");
const [work, ...only] = process.argv.slice(2);
const npm = {
  registry: "https://registry.npmjs.org/",
  httpsProxy: process.env.HTTPS_PROXY,
  ignoreScripts: true,
  cache: path.join(work, `cache-${process.pid}`),
};

/**
 * Unpack a release and what it is tied to: a dependency with one exact version belongs to it.
 * With `alone` it does not: other releases of the package accept several versions of it.
 */
async function unpack(name, version, folder, alone, done = new Set()) {
  if (done.has(name)) return;
  done.add(name);
  const target = path.join(folder, "node_modules", name);
  await pacote.extract(`${name}@${version}`, target, npm);
  const { dependencies = {} } = JSON.parse(fs.readFileSync(path.join(target, "package.json"), "utf8"));
  for (const [other, wanted] of Object.entries(dependencies)) {
    if (semver.valid(wanted) && !alone) await unpack(other, wanted, folder, alone, done);
  }
}

/** The prints of one release, or null when it cannot be packed. */
async function readRelease(name, version, alone) {
  const folder = fs.mkdtempSync(path.join(work, "release-"));
  try {
    const own = new Set();
    await unpack(name, version, folder, alone, own);
    const entries = [name];
    if (fs.existsSync(path.join(folder, "node_modules", name, "client.js"))) entries.push(`${name}/client`);
    const result = await esbuild.build({
      stdin: {
        contents: entries.map((e, i) => `import * as m${i} from ${JSON.stringify(e)}; console.log(m${i});`).join("\n"),
        resolveDir: folder,
      },
      absWorkingDir: folder,
      bundle: true,
      minify: true,
      write: false,
      format: "esm",
      platform: "browser",
      logLevel: "silent",
      define: { "process.env.NODE_ENV": '"production"' },
      loader: { ".css": "empty", ".svg": "empty", ".png": "empty", ".gif": "empty", ".woff": "empty", ".woff2": "empty", ".ttf": "empty" },
      plugins: [
        {
          name: "leave-other-packages-out",
          setup(build) {
            build.onResolve({ filter: /^[^./]/ }, ({ path: wanted }) => {
              const other = wanted.split("/").slice(0, wanted.startsWith("@") ? 2 : 1).join("/");
              return own.has(other) ? undefined : { path: wanted, external: true };
            });
          },
        },
      ],
    });
    return [...functionPrints(result.outputFiles[0].text)];
  } catch {
    return null;
  } finally {
    fs.rmSync(folder, { recursive: true, force: true });
  }
}

async function readPackage(name, alone) {
  const file = path.join(work, `${name.replace("/", "__")}.json`);
  const known = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")) : {};
  const all = Object.keys((await pacote.packument(name, npm)).versions)
    .filter((version) => !semver.prerelease(version))
    .sort(semver.compare);
  const releases = all.slice(-MAX_RELEASES);
  const todo = releases.filter((version) => !(version in known));
  await Promise.all(
    Array.from({ length: PARALLEL }, async () => {
      for (let version = todo.pop(); version; version = todo.pop()) known[version] = await readRelease(name, version, alone);
    }),
  );
  fs.writeFileSync(file, JSON.stringify(known));
  fs.rmSync(npm.cache, { recursive: true, force: true });
  const readable = releases.filter((version) => known[version]?.length);
  process.stderr.write(`${name}: ${readable.length} of ${all.length} releases\n`);
  return { releases, cut: all.length > releases.length, prints: known };
}

/** [0,1,2,5] as "0-2,5" */
function spans(indexes) {
  const parts = [];
  for (const i of indexes) {
    const last = parts[parts.length - 1];
    if (last && last[1] === i - 1) last[1] = i;
    else parts.push([i, i]);
  }
  return parts.map(([a, b]) => (a === b ? a : `${a}-${b}`)).join(",");
}

function write(technologies) {
  // A function that several technologies contain says nothing about one of them.
  const owners = new Map();
  for (const { name, packages } of technologies) {
    for (const { prints } of packages) {
      for (const print of new Set(Object.values(prints).flatMap((p) => p ?? []))) {
        owners.set(print, owners.has(print) && owners.get(print) !== name ? null : name);
      }
    }
  }
  const lines = [
    "# Made by tools/build-library-functions.js. Do not edit by hand.",
    "# > technology, npm package, cut (older releases exist) or all, releases",
    "# releases as positions in that list, prints of 8 characters each",
  ];
  for (const { name, packages } of technologies) {
    for (const { npm: id, releases, cut, prints } of packages) {
      // A release that could not be packed stays in the list: it can still be the one in use,
      // so it counts as having what both releases beside it have.
      const readable = releases.map((version) => (prints[version]?.length ? new Set(prints[version]) : null));
      const first = readable.findIndex(Boolean);
      if (first < 0) continue;
      const kept = releases.slice(first);
      const sets = readable.slice(first);
      const beside = (i, step) => {
        for (let j = i; j >= 0 && j < sets.length; j += step) if (sets[j]) return sets[j];
        return new Set();
      };
      const full = sets.map((set, i) => set ?? new Set([...beside(i, -1)].filter((p) => beside(i, 1).has(p))));
      const where = new Map();
      full.forEach((set, i) => {
        for (const print of set) {
          if (owners.get(print) !== name) continue;
          if (!where.has(print)) where.set(print, []);
          where.get(print).push(i);
        }
      });
      const groups = new Map();
      for (const [print, indexes] of [...where].sort(([a], [b]) => (a < b ? -1 : 1))) {
        const key = spans(indexes);
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key).push(print);
      }
      lines.push([">", name, id, cut || first > 0 ? "cut" : "all", kept.join(" ")].join("\t"));
      for (const [key, group] of groups) lines.push(`${key}\t${group.slice(0, KEEP).join("")}`);
    }
  }
  const file = path.join(root, "library-functions.tsv.gz");
  fs.writeFileSync(file, zlib.gzipSync(`${lines.join("\n")}\n`, { level: 9 }));
  process.stderr.write(`${file}: ${technologies.length} technologies, ${fs.statSync(file).size} bytes\n`);
}

async function main() {
  fs.mkdirSync(work, { recursive: true });
  const technologies = fs
    .readFileSync(path.join(__dirname, "libraries.tsv"), "utf8")
    .split(/\r?\n/)
    .filter((line) => line && !line.startsWith("#"))
    .map((line) => line.split("\t"))
    .filter(([name]) => !only.length || only.includes(name));
  const result = [];
  for (const [name, ids, alone] of technologies) {
    const packages = [];
    for (const id of ids.split(",")) packages.push({ npm: id, ...(await readPackage(id, alone === "alone")) });
    result.push({ name, packages });
  }
  write(result);
}

main().catch((error) => {
  process.stderr.write(`${error.stack}\n`);
  process.exit(1);
});
