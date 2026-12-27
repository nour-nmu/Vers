// node --test tests/   (no browser needed: this tests how the fingerprints are compared)
"use strict";
const assert = require("node:assert/strict");
const test = require("node:test");
const fs = require("node:fs");
const path = require("node:path");
const { detect, namedScripts, parsePattern, readTitles, readVersion, titleOwner } = require("../browser-detect.js");

const APPS = {
  "Shop CMS": {
    cats: [1],
    cpe: "cpe:2.3:a:shop:cms:*:*:*:*:*:*:*:*",
    meta: { generator: ["^shop cms ?([\\d.]+)?\\;version:\\1"] },
    implies: ["PHP", "Maybe\\;confidence:10"],
  },
  PHP: { cats: [27], headers: { "x-powered-by": "^php/?([\\d.]+)?\\;version:\\1" } },
  Maybe: {},
  React: { cats: [12], js: { "React.version": "^([\\d.]+)$\\;version:\\1" } },
  "Chart.js": { cats: [25], js: { Chart: "\\;confidence:50" } },
  "Three.js": { js: { "THREE.REVISION": "^(\\d+)\\;version:\\1" } },
  Weak: { html: ["<main\\;confidence:25"] },
  Tracker: { cookies: { "trk_*": "" } },
  Slow: { scripts: [".+slowmark:([\\d.]+)\\;version:\\1"] },
  Stuck: { scripts: ["(a+)+$"] },
  Snap: { cats: [22], headers: { server: "snap/([.\\d]+)\\;version:\\1" } },
  "Next UI": { scripts: ["nextui"] },
};
const page = (parts) => ({
  headers: {}, cookies: [], meta: [], html: "", css: "", scriptUrls: [], scripts: [], js: {}, dom: [],
  versions: [],
  ...parts,
});
const found = (parts) =>
  Object.fromEntries(detect(APPS, page(parts)).map((t) => [t.name, t.version]));

test("a version comes from the group that the rule names", () => {
  assert.deepEqual(found({ headers: { "x-powered-by": "PHP/8.1.2" } }), { PHP: "8.1.2" });
  assert.deepEqual(found({ js: { "React.version": "18.2.0" } }), { React: "18.2.0" });
  assert.deepEqual(found({ js: { "THREE.REVISION": "130" } }), { "Three.js": "0.130.0" });
  assert.equal(readVersion("\\1?\\1:", ["x", "4.2"]), "4.2");
  assert.equal(readVersion("\\1", ["x", "latest"]), "", "a word is not a version");
});

test("what a technology needs is marked as inferred and has no version", () => {
  const all = detect(APPS, page({ meta: [["generator", "Shop CMS 4.2"]] }));
  assert.deepEqual(all.map((t) => [t.name, t.version, t.inferred]), [
    ["Shop CMS", "4.2", false],
    ["PHP", "", true],
  ]);
  assert.equal(all[0].category, "CMS");
});

test("weak rules alone do not count", () => {
  assert.deepEqual(found({ html: "<main>" }), {});
});

test("a cookie's value is not repeated", () => {
  const [tracker] = detect(APPS, page({ cookies: [["trk_id", "secret-session"]] }));
  assert.equal(tracker.name, "Tracker");
  assert.ok(!JSON.stringify(tracker).includes("secret-session"));
});

test("a library's comment names its version, a mention does not", () => {
  const scripts = [{ url: "/a.js", text: "x();/*!\n * Chart v3.5.0\n */" }];
  assert.deepEqual(found({ scripts }), { "Chart.js": "3.5.0" });
  const mention = [{ url: "/a.js", text: "/* tested together with Chart v3.5.0 */" }];
  assert.deepEqual(found({ scripts: mention }), {});
});

test("a variable's version counts for a listed library only", () => {
  const versions = [["Chart.version", "3.5.0"], ["myApp.version", "1.0.0"]];
  assert.deepEqual(found({ versions }), { "Chart.js": "3.5.0" });
});

test("an unlisted library counts when its comment has a clear version", () => {
  const scripts = [{ url: "/a.js", text: "/* flatpickr v4.6.9,, @license MIT */ /* step 1.2 */" }];
  assert.deepEqual(found({ scripts }), { flatpickr: "4.6.9" });
});

test("no expression can keep the scan busy", () => {
  const scripts = [{ url: "/a.js", text: "a".repeat(60) + "b slowmark:1.2.3" + "y".repeat(500000) }];
  const start = Date.now();
  assert.deepEqual(found({ scripts }), { Slow: "1.2.3" });
  assert.ok(Date.now() - start < 3000);
  assert.equal(parsePattern("(?<=broken"), null);
});

test("scripts of other pages are found by the names that a build tool gives them", () => {
  const text = `const d=["assets/About-Ct0jJvB3.js","assets/about.css"];import("./Shop-x9Yz12.js");
    import("https://other.test/a-1b2c.js");f("./plain.js");f("/_next/static/chunks/main.js")`;
  const scripts = [
    { url: "https://site.test/assets/index-BM5oEnij.js", text },
    { url: "https://cdn.test/assets/x-1a.js", text: 'import("./y-2b.js")' },
  ];
  assert.deepEqual(namedScripts(scripts, "site.test"), [
    "https://site.test/assets/About-Ct0jJvB3.js",
    "https://site.test/assets/Shop-x9Yz12.js",
    "https://site.test/_next/static/chunks/main.js",
  ]);
});

test("a part of another name is not a technology", () => {
  const script = (text) => ({ scripts: [{ url: "http://h/a.js", text }] });
  assert.deepEqual(found(script("var nextUi = 1")), {});
  assert.deepEqual(found(script('theme("nextui")')), { "Next UI": "" });
  assert.deepEqual(found(script("/*! Snap.js v2.0.0 */")), { "Snap.js": "2.0.0" }, "not the server Snap");
});

test("a product is known by the title of its start page", () => {
  const titles = readTitles("# title, technology\r\nnagios\tNagios\r\napache tomcat\tTomcat\r\nspark master at\tSpark\r\n");
  assert.equal(titles.size, 3, "Windows line endings and comments");
  for (const [title, name] of [
    ["Nagios", "Nagios"],
    ["Nagios - Login", "Nagios"],
    ["Apache  Tomcat/9.0.50", "Tomcat"],
    ["Spark Master at spark://10.0.0.1:7077", "Spark"],
    ["How we use Nagios", undefined],
    ["Nagios alternatives", undefined],
    ["Apache Tomcat training courses", undefined],
    ["Login", undefined],
    ["", undefined],
  ]) assert.equal(titleOwner(titles, title), name, title);
  const [hit] = detect(APPS, page({ title: "Nagios" }), titles);
  assert.deepEqual([hit.name, hit.type, hit.version], ["Nagios", "title", ""]);
});

test("the listed titles do not name a product for a title that says nothing", () => {
  const titles = readTitles(fs.readFileSync(path.join(__dirname, "../page-titles.tsv"), "utf8"));
  assert.ok(titles.size > 250);
  for (const title of ["Login", "Sign in", "Dashboard", "Home", "Admin Console", "Welcome", "Student Portal", "Web Login"]) {
    assert.equal(titleOwner(titles, title), undefined, title);
  }
  assert.equal(titleOwner(titles, "Oracle PeopleSoft Sign-in"), "Oracle PeopleSoft");
});

test("PeopleSoft is known without its title", () => {
  const { apps } = JSON.parse(fs.readFileSync(path.join(__dirname, "../own-fingerprints.json"), "utf8"));
  const names = (parts) => detect(apps, page(parts)).map((t) => t.name);
  assert.deepEqual(names({ cookies: [["web1-8000-PORTAL-PSJSESSIONID", "secret"]] }), ["Oracle PeopleSoft"]);
  assert.deepEqual(names({ headers: { respondingwithsignonpage: "true" } }), ["Oracle PeopleSoft"]);
  assert.deepEqual(names({ html: '<script src="/cs/ps/cache/PT_ISCROLLSAVE_MIN_1.js">' }), ["Oracle PeopleSoft"]);
  assert.deepEqual(names({ cookies: [["JSESSIONID", "x"]], html: '<a href="/cs/news">' }), []);
});
