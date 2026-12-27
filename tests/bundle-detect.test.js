// node --test tests/   (needs acorn and acorn-walk)
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const zlib = require("node:zlib");
const { compare, findLibraries, functionPrints, readReference } = require("../bundle-detect.js");

const library = (releases, prints, cut = false) => ({
  name: "Lib",
  releases,
  cut,
  prints: new Map(Object.entries(prints)),
});
const RELEASES = ["1.0.0", "1.1.0", "1.2.0", "2.0.0"];
const names = Array.from({ length: 20 }, (_, i) => `common${i}`); // functions of every release
const always = Object.fromEntries(names.map((name) => [name, [[0, 3]]]));
const seen = (...others) => new Set([...names, ...others]);

test("renamed variables and removed spaces do not change a function's print", () => {
  const long = `function send(address, options) { if (options.retry > 25) return fetch(address, { method: "POST" }); }`;
  const packed = `const x=1;function a(b,c){if(c.retry>25)return fetch(b,{method:"POST"})}`;
  assert.equal(functionPrints(long).size, 1);
  assert.deepEqual(functionPrints(long), functionPrints(packed));
  assert.notDeepEqual(functionPrints(long), functionPrints(long.replace("retry", "again")));
});

test("text that is not JavaScript has no prints", () => {
  assert.equal(functionPrints("<html>not a script</html>").size, 0);
});

test("one release that explains everything is exact", () => {
  const lib = library(RELEASES, { ...always, d: [[1, 1]] });
  assert.equal(compare(lib, seen("d", "other")).version, "1.1.0");
});

test("releases that fit equally well are a range", () => {
  const lib = library(RELEASES, { ...always, d: [[1, 2]] });
  assert.equal(compare(lib, seen("d")).version, "1.1.0 - 1.2.0");
});

test("a release that leaves functions unexplained is widened by the ones beside it", () => {
  const lib = library(RELEASES, { ...always, d: [[1, 1]], e: [[1, 1]], f: [[1, 1]], g: [[2, 2]] });
  assert.equal(compare(lib, seen("d", "e", "f", "g")).version, "1.0.0 - 1.2.0");
});

test("beyond the listed releases no version is given", () => {
  const newest = library(RELEASES, { ...always, d: [[3, 3]], e: [[3, 3]], f: [[3, 3]], g: [[0, 0]] });
  assert.equal(compare(newest, seen("d", "e", "f", "g")).version, "");
  const oldest = library(RELEASES, { ...always, d: [[0, 0]], e: [[0, 0]], f: [[0, 0]], g: [[2, 2]] }, true);
  assert.equal(compare(oldest, seen("d", "e", "f", "g")).version, "");
});

test("releases that are only a little worse stay possible", () => {
  const both = [[1, 2]];
  const lib = library([...RELEASES, "2.1.0"], { ...always, d: both, e: both, f: [[1, 1]], g: [[1, 1]], h: [[2, 2]] });
  const hit = compare(lib, seen("d", "e", "f", "g", "h"));
  assert.equal(hit.version, "1.0.0 - 2.0.0");
  assert.deepEqual(hit.majors, { 1: "1.0.0 - 1.2.0", 2: "2.0.0" });
});

test("a few functions, or functions of many releases, are not a library", () => {
  const lib = library(RELEASES, { a: [[0, 0]], b: [[1, 1]], c: [[2, 2]], d: [[3, 3]] });
  assert.equal(compare(lib, new Set(["a", "b"])), null);
  assert.equal(compare(library(RELEASES, { a: [[0, 0]], b: [[0, 0]], c: [[0, 0]] }), new Set(["a", "b", "c"])), null);
  assert.equal(compare(lib, new Set(["a", "b", "c", "d"])), null);
});

test("the reference file is read with either kind of line ending", () => {
  const code = [1, 2, 3, 4].map((n) => `function f${n}(o) { return o.first${n} + o.second${n} + o.third${n}; }`).join("\n");
  const prints = [...functionPrints(code)];
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "vers-")), "reference.gz");
  for (const end of ["\n", "\r\n"]) {
    const lines = ["# a comment", ">\tLib\tlib\tall\t1.0.0 1.1.0 1.2.0", `0-1\t${prints.slice(0, 2).join("")}`, `1\t${prints.slice(2).join("")}`, ""];
    fs.writeFileSync(file, zlib.gzipSync(lines.join(end)));
    const [hit] = findLibraries(readReference(file), [{ file: "a.js", text: code }]);
    assert.deepEqual([hit.name, hit.version, hit.matched, hit.script], ["Lib", "1.1.0", 4, "a.js"]);
  }
});
