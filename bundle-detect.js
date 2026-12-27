#!/usr/bin/env node
// Find the versions of libraries that are packed into a website's scripts.
//
//   node bundle-detect.js <library-functions.tsv.gz> <script> [<script> ...]
//
// Build tools rename variables and remove version numbers, but they keep property names, texts
// and larger numbers. So every function gets a print of those, and the prints are compared with
// the ones of every release in library-functions.tsv.gz (made by tools/build-library-functions.js).
//
// Prints one JSON object per library: { name, version, majors, matched, seen, releases, script }.
// "version" is a release, a range such as "6.27.0 - 7.0.0", or "" when no version is certain.
// "majors" has the part of it for each major version, for libraries that state only that number:
// { "6": "6.27.0 - 6.30.6", "7": "7.0.0" }.
"use strict";

const { createHash } = require("crypto");
const fs = require("fs");
const zlib = require("zlib");

const MIN_MATCHES = 4; // functions; fewer are chance
const MIN_SHARE = 0.92; // of the library's functions in the script, in one single release
const MAX_SCRIPT = 5_000_000; // characters

/** The prints of all functions in `code`: a Set of short hashes. */
function functionPrints(code) {
  const acorn = require("acorn");
  const walk = require("acorn-walk");
  const options = { ecmaVersion: "latest", allowReturnOutsideFunction: true, allowHashBang: true };
  let tree;
  try {
    tree = acorn.parse(code, { ...options, sourceType: "module" });
  } catch {
    try {
      tree = acorn.parse(code, { ...options, sourceType: "script" });
    } catch {
      return new Set(); // not JavaScript, or newer than this parser
    }
  }

  const prints = new Set();
  const open = []; // the functions around the current place, each with its marks
  const mark = (text) => open.forEach((marks) => marks.add(text));
  const name = (node) => node.computed || mark(`.${(node.property ?? node.key).name ?? (node.property ?? node.key).value}`);
  const visitors = { ...walk.base };
  const visit = (type, before) => {
    visitors[type] = (node, state, next) => {
      before(node);
      walk.base[type](node, state, next);
    };
  };
  visit("MemberExpression", name);
  visit("Property", name);
  visit("MethodDefinition", name);
  visit("PropertyDefinition", name);
  visit("TemplateElement", (node) => node.value.cooked?.length > 2 && mark(`"${node.value.cooked}`));
  visit("Literal", ({ value, regex }) => {
    if (regex) mark(`/${regex.pattern}`);
    else if (typeof value === "string" && value.length > 2) mark(`"${value}`);
    else if (typeof value === "number" && value > 9) mark(`#${value}`);
  });
  // walk.base has one visitor for all kinds of functions, under the name Function.
  visitors.Function = (node, state, next) => {
    const marks = new Set();
    open.push(marks);
    walk.base.Function(node, state, next);
    open.pop();
    if (marks.size >= 3) {
      prints.add(createHash("sha1").update([...marks].sort().join("\0")).digest("base64").slice(0, 8));
    }
  };
  walk.recursive(tree, null, {}, visitors);
  return prints;
}

/**
 * The reference: [{ name, releases: ["1.0.0", ...], cut, prints: Map(print -> [[from, to], ...]) }].
 * `cut` is true when older releases exist that are not listed.
 */
function readReference(file) {
  const libraries = [];
  for (const line of zlib.gunzipSync(fs.readFileSync(file)).toString().split(/\r?\n/)) {
    const cells = line.split("\t");
    if (cells[0] === ">") {
      const [, name, npm, cut, releases] = cells;
      libraries.push({ name, npm, cut: cut === "cut", releases: releases.split(" "), prints: new Map() });
    } else if (cells.length === 2 && !line.startsWith("#")) {
      const spans = cells[0].split(",").map((span) => span.split("-").map(Number));
      const last = libraries[libraries.length - 1];
      for (let at = 0; at < cells[1].length; at += 8) {
        last.prints.set(cells[1].slice(at, at + 8), spans.map(([from, to = from]) => [from, to]));
      }
    }
  }
  return libraries;
}

const majorOf = (release) => release.split(".")[0];

/** Releases in order, as "1.2.0", "1.2.0 - 1.4.1" or "". */
function asRange(releases) {
  const [first = "", last = ""] = [releases[0], releases[releases.length - 1]];
  return first === last ? first : `${first} - ${last}`;
}

/** The releases that explain the most prints: { matched, seen, version, majors, releases } or null. */
function compare(library, prints) {
  const counts = new Array(library.releases.length + 1).fill(0); // differences, summed below
  let seen = 0;
  for (const print of prints) {
    const spans = library.prints.get(print);
    if (!spans) continue;
    seen += 1;
    for (const [from, to] of spans) {
      counts[from] += 1;
      counts[to + 1] -= 1;
    }
  }
  for (let i = 1; i < counts.length; i += 1) counts[i] += counts[i - 1];
  counts.pop();
  const matched = Math.max(...counts);
  if (matched < MIN_MATCHES || matched / seen < MIN_SHARE) return null;

  // Each function that the best release does not explain lets another release be the real one.
  const enough = matched - (seen - matched);
  const best = counts.flatMap((count, i) => (count >= enough ? [i] : []));
  let [from, to] = [best[0], best[best.length - 1]];
  // Functions that no single release explains: this can be a release that is not listed, which
  // then looks like the ones beside it.
  if (matched < seen) {
    from -= 1;
    to += 1;
  }
  const known = to < library.releases.length && (from >= 0 || !library.cut);
  const fitting = known ? library.releases.slice(Math.max(from, 0), to + 1) : [];
  const majors = {};
  for (const major of new Set(fitting.map(majorOf))) {
    majors[major] = asRange(fitting.filter((release) => majorOf(release) === major));
  }
  return { matched, seen, releases: best.length, version: asRange(fitting), majors };
}

/** All libraries of the reference that are in `scripts`: [{ file, text }]. */
function findLibraries(libraries, scripts) {
  const found = new Map();
  for (const { file, text } of scripts) {
    const prints = functionPrints(text.slice(0, MAX_SCRIPT));
    for (const library of libraries) {
      const hit = compare(library, prints);
      const old = found.get(library.name);
      // One technology can have several packages, and a website can have it in several files.
      if (hit && (!old || hit.matched > old.matched)) found.set(library.name, { name: library.name, ...hit, script: file });
    }
  }
  return [...found.values()];
}

if (require.main === module) {
  const [reference, ...files] = process.argv.slice(2);
  const scripts = files.map((file) => ({ file, text: fs.readFileSync(file, "utf8") }));
  for (const hit of findLibraries(readReference(reference), scripts)) {
    process.stdout.write(`${JSON.stringify(hit)}\n`);
  }
}

module.exports = { functionPrints, readReference, compare, findLibraries };
