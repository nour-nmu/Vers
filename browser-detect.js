#!/usr/bin/env node
// Open one page in a headless browser, as a visitor would, and compare what it loads with a
// public list of technology fingerprints (the format of Wappalyzer, as kept by wappalyzergo).
//
//   node browser-detect.js <url> <fingerprints.json> <scripts folder>
//
// Two files beside this one add what that list does not know: own-fingerprints.json has the same
// format, and page-titles.tsv has the titles by which products name themselves.
//
// Prints one JSON object: { url, technologies: [{ name, version, category, type, location,
// value, inferred }], scripts: [{ file, url }] }. The scripts that the page loaded are saved in
// the folder, so that other stages can read them without downloading them again.
//
// The browser stays on the host of <url>: it does not open pages of another host. It sends only
// GET and HEAD requests, types nothing and clicks nothing.
"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const LOAD_MS = Number(process.env.VERS_BROWSER_LOAD_MS) || 20000;
const REDIRECTS = 5; // that a page starts itself, one after another
const REDIRECT_MS = 10000; // the longest delay of such a redirect
const QUIET_MS = 5000; // at most this long for scripts that load more scripts
const MAX_SCRIPTS = 80;
const MAX_PARTS = 40; // scripts of other pages of the website, which this page only names
const MAX_TEXT = 5_000_000; // characters of one file that are searched
const MATCH_MS = 300; // for one expression, so that no page can keep the scan busy

// A rule that fits nearly every website: this one is the word "trident/", an old browser's name.
const SKIPPED = ["Trident AB"];

// The list's own category numbers, in the words that Vers uses.
const CATEGORIES = {
  "Web Server": [22, 33, 64],
  "Language / Runtime": [27],
  CMS: [1, 2, 6, 8, 11, 21],
  "CMS Plugin": [87, 100],
  "CMS Theme": [80],
  JavaScript: [12, 18, 25, 26, 59, 66],
  Database: [34],
  "Operating System": [28],
  "WAF / CDN": [16, 31],
  Analytics: [10, 42],
  Font: [17],
};

/** "regex\;version:\1\;confidence:50" as { regex, version, confidence }. */
function parsePattern(text) {
  const [source, ...tags] = String(text).split("\\;");
  const pattern = { version: "", confidence: 100 };
  for (const tag of tags) {
    const at = tag.indexOf(":");
    if (tag.slice(0, at) === "version") pattern.version = tag.slice(at + 1);
    if (tag.slice(0, at) === "confidence") pattern.confidence = Number(tag.slice(at + 1));
  }
  try {
    // ".+" in front changes no match, but makes the search of a large file extremely slow.
    pattern.regex = new RegExp(source.replace(/^\.[+*]/, ""), "i");
  } catch {
    return null; // written for another regular expression engine
  }
  return pattern;
}

/** The version in a match: "\1" is a group, "\1?a:b" is a when the group matched, else b. */
function readVersion(template, match) {
  const version = template
    .replace(/\\(\d)\?([^:]*):(.*)$/, (_, n, yes, no) => (match[n] ? yes : no))
    .replace(/\\(\d)/g, (_, n) => match[n] ?? "")
    .trim();
  return /^\d[\w.+-]{0,30}$/.test(version) ? version : "";
}

/** The first match of `regex` in `texts` as [match, index], or null. Stops after MATCH_MS. */
const sandbox = vm.createContext({});
const search = new vm.Script(
  "(() => { for (let i = 0; i < texts.length; i++) { const m = regex.exec(texts[i]); if (m) return [m, i]; } return null; })()",
);
function firstMatch(regex, texts) {
  Object.assign(sandbox, { regex, texts });
  try {
    return search.runInContext(sandbox, { timeout: MATCH_MS });
  } catch {
    return null;
  }
}

/** Everything that the fingerprints of `apps` find in `page`. */
function detect(apps, page, titles = new Map()) {
  const found = new Map();
  const add = (name, hit) => {
    const old = found.get(name);
    if (!old) found.set(name, hit);
    else {
      old.confidence = Math.min(100, old.confidence + hit.confidence);
      if (!old.version && hit.version) {
        Object.assign(old, { ...hit, confidence: old.confidence });
      }
    }
  };
  const test = (name, patterns, text, type, location) => {
    for (const raw of [patterns].flat()) {
      const pattern = parsePattern(raw);
      const texts = [text].flat();
      const [match, index] = (pattern && firstMatch(pattern.regex, texts)) ?? [];
      if (!match) continue;
      add(name, {
        version: readVersion(pattern.version, match),
        confidence: pattern.confidence,
        type,
        location: [location].flat()[index] ?? location,
        // A cookie's value can identify a session, so it is never repeated.
        value: type === "cookie" ? location : (match[0] || texts[index]).slice(0, 200),
      });
    }
  };

  const scriptTexts = page.scripts.map((s) => s.text);
  const scriptNames = page.scripts.map((s) => s.url);
  for (const [name, app] of Object.entries(apps)) {
    for (const [key, p] of Object.entries(app.headers ?? {})) {
      const value = page.headers[key.toLowerCase()];
      if (value === undefined) continue;
      if (key.toLowerCase() === "set-cookie") test(name, p, value, "cookie", key);
      else test(name, p, value, "header", key);
    }
    for (const [key, p] of Object.entries(app.cookies ?? {})) {
      const wanted = key.trim().toLowerCase();
      for (const [cookie, value] of page.cookies) {
        const seen = cookie.toLowerCase();
        const same = wanted.endsWith("*")
          ? seen.startsWith(wanted.slice(0, -1))
          : wanted.startsWith("*")
            ? seen.endsWith(wanted.slice(1))
            : seen === wanted;
        if (same) test(name, p, value, "cookie", cookie);
      }
    }
    for (const [key, p] of Object.entries(app.meta ?? {})) {
      for (const [meta, value] of page.meta) {
        if (meta === key.toLowerCase()) test(name, p.length ? p : "", value, "meta", key);
      }
    }
    for (const p of app.scriptSrc ?? []) {
      test(name, p, page.scriptUrls, "script", "script address");
    }
    for (const p of app.html ?? []) test(name, p, page.html, "html", "page");
    for (const p of app.css ?? []) test(name, p, page.css, "css", "styles");
    for (const p of app.scripts ?? []) {
      // One plain word, such as "nextui", is also a part of other names, such as "nextUi".
      const word = /^[a-z]+$/.test(p) && new RegExp(`\\b${p}\\b`);
      const texts = word ? scriptTexts.map((text) => (word.test(text) ? text : "")) : scriptTexts;
      test(name, p, texts, "script", scriptNames);
    }
    for (const [key, p] of Object.entries(app.js ?? {})) {
      const value = page.js[key];
      if (value !== undefined) test(name, p, value, "js", key);
    }
  }
  const titled = titleOwner(titles, page.title ?? "");
  if (titled) add(titled, { version: "", confidence: 100, type: "title", location: "title", value: page.title });
  for (const hit of page.dom) test(hit.name, hit.pattern, hit.value, "dom", hit.selector);

  const listedName = nameFinder(apps);
  for (const hit of findBanners(listedName, page.scripts)) add(hit.name, hit);
  // Many libraries keep their version in their own variable, such as echarts.version.
  for (const [variable, version] of page.versions) {
    const name = listedName(variable.split(".")[0]);
    if (name) add(name, { version, confidence: 100, type: "js", location: variable, value: version });
  }

  // The list tells Flask by Werkzeug, the server under it, whose version is not Flask's.
  const flask = found.get("Flask");
  if (flask?.type === "header") flask.version = "";

  // Three.js calls its version 0.130.0 "130".
  const three = found.get("Three.js");
  if (/^\d+$/.test(three?.version)) three.version = `0.${three.version}.0`;

  for (const [name, hit] of found) if (hit.confidence < 50) found.delete(name);
  // What a technology cannot run without, such as PHP for WordPress. Never with a version.
  for (const name of found.keys()) {
    for (const raw of apps[name]?.implies ?? []) {
      const [implied, ...tags] = raw.split("\\;");
      const weak = tags.some((t) => /^confidence:/.test(t) && Number(t.slice(11)) < 50);
      if (weak || found.has(implied) || !apps[implied]) continue;
      found.set(implied, {
        version: "",
        type: "implied",
        location: name,
        value: `needed by ${name}`,
        inferred: true,
      });
    }
  }
  return [...found].map(([name, { confidence, name: _, ...hit }]) => ({
    name,
    category: categoryOf(apps[name] ?? {}),
    inferred: false,
    ...hit,
  }));
}

// What a sign-in page adds to the name of the product.
const PAGE_WORDS = /\b(log ?in|log ?on|sign ?in|admin(istration)?|console|dashboard|home|welcome( to)?|web)\b/g;

/**
 * The product whose title is `title`, or undefined. A title of one word must be the whole title,
 * apart from words such as "Login", because an article can also be about Nagios. A longer one may
 * be followed by a sign or a number: "Apache Tomcat/9.0.50".
 */
function titleOwner(titles, title) {
  const plain = (text) => text.toLowerCase().replace(/\s+/g, " ").trim();
  const bare = (text) => plain(text.replace(PAGE_WORDS, " ").replace(/^[\s|:–—-]+|[\s|:–—-]+$/g, ""));
  const text = plain(title);
  if (!text) return undefined;
  for (const [listed, name] of titles) {
    if (text === listed || (bare(listed) && bare(text) === bare(listed))) return name;
    if (listed.includes(" ") && text.startsWith(listed)) {
      const next = text.slice(listed.length);
      if (/ at$/.test(listed) || /^\s*[^\sa-z]/.test(next)) return name;
    }
  }
  return undefined;
}

/** page-titles.tsv as a map from title to technology. */
function readTitles(text) {
  const lines = text.split(/\r?\n/).filter((line) => line && !line.startsWith("#"));
  return new Map(lines.map((line) => line.split("\t")));
}

/**
 * A function that finds the listed spelling of a name: "chart" is "Chart.js". Only for what can
 * be in a script: "Snap.js" is not the web server that the list calls "Snap".
 */
function nameFinder(apps) {
  const key = (name) => name.toLowerCase().replace(/[^a-z0-9]/g, "").replace(/js$/, "");
  const names = new Map();
  for (const [name, app] of Object.entries(apps)) {
    const onlyServer = app.headers && !app.js && !app.scriptSrc && !app.scripts && !app.dom;
    if (!onlyServer) names.set(key(name), names.has(key(name)) ? null : name);
  }
  return (name) => names.get(key(name));
}

// Parts that Vue I18n ships inside itself. Their banners name no product.
const INNER_PARTS = /^(core-base|shared|message-compiler|devtools-if)$/i;

/**
 * Libraries that name themselves in a comment: "/*! Swiper 6.8.0", "@license DOMPurify 2.3.0".
 * A library that is not listed counts when it writes its version as "flatpickr v4.6.9".
 */
function findBanners(listedName, scripts) {
  const banner =
    /(?:\/\*[!*]?|@license|@preserve)[\s*]{0,20}(?:@license |@preserve )?([A-Za-z][\w.-]*(?: [A-Za-z][\w.-]*)?)(?: PACKAGED)?(?: -|,|:)? (v|version )?(\d+\.\d+(?:\.\d+)*(?:-[\w.]+)?)(?![\w.])/gi;
  const hits = [];
  for (const { url, text } of scripts) {
    for (const match of [...text.matchAll(banner)].slice(0, 200)) {
      const own = match[2] === "v" && /^[a-z][\w.-]{2,30}$/i.test(match[1]) ? match[1] : "";
      const name = listedName(match[1].replace(/ PACKAGED$/, "")) || own;
      if (!name || INNER_PARTS.test(name)) continue;
      const value = match[0].replace(/\s+/g, " ").slice(0, 200);
      hits.push({ name, version: match[3], confidence: 100, type: "script", location: url, value });
    }
  }
  return hits;
}

/**
 * The scripts that `scripts` name but did not load. A packed website keeps the code of its other
 * pages in files such as "./about-Ct0jJvB3.js" or "assets/about-Ct0jJvB3.js". Only on `host`.
 */
function namedScripts(scripts, host) {
  const loaded = new Set(scripts.map((s) => s.url));
  const named = new Set();
  for (const { url, text } of scripts) {
    if (new URL(url).hostname !== host) continue;
    for (const [, address] of text.matchAll(/["'`]((?:\.{0,2}\/)?[\w@./-]{1,200}\.m?js)["'`]/g)) {
      const file = address.split("/").pop();
      // Names that a build tool made: they carry a hash, or stand in its own folder.
      if (!/[-.]([\w-]*\d[\w-]*|[\w-]{8,})\.m?js$/.test(file) && !address.includes("_next/static/")) continue;
      // "assets/a-1b2c.js" counts from the folder above when the script itself is in assets/.
      const [folder] = address.split("/");
      const parent = new URL(url).pathname.split("/").slice(-2, -1)[0];
      const base = !/^[./]/.test(address) && folder === parent ? new URL("..", url) : url;
      const { href, hostname } = new URL(address, base);
      if (hostname === host && !loaded.has(href)) named.add(href);
    }
  }
  return [...named].slice(0, MAX_PARTS);
}

function categoryOf(app) {
  for (const [category, ids] of Object.entries(CATEGORIES)) {
    if ((app.cats ?? []).some((id) => ids.includes(Number(id)))) return category;
  }
  return "Technology";
}

/** In the page: the values of the global variables in `names`, as short text. */
function readGlobals(names) {
  const values = {};
  for (const name of names) {
    try {
      let value = window;
      for (const part of name.split(".")) {
        value = value == null ? undefined : value[part];
        if (value === undefined) break;
      }
      // An element with that id is also a property of window, but not a variable.
      if (value == null || value === false) continue;
      if (value instanceof Element || value instanceof HTMLCollection) continue;
      values[name] = /^(string|number)$/.test(typeof value) ? String(value).slice(0, 200) : "true";
    } catch {
      // A getter of the page that fails says nothing.
    }
  }
  return values;
}

/** In the page: ["echarts.version", "5.1.2"] for every variable that has a version. */
function readVersions() {
  const versions = [];
  for (const name of Object.getOwnPropertyNames(window).slice(0, 5000)) {
    try {
      const value = window[name];
      if (!value || !/^(object|function)$/.test(typeof value) || value === window) continue;
      if (value instanceof Element) continue;
      for (const key of ["version", "VERSION", "Version"]) {
        const version = value[key];
        // Libraries that recognize browsers can hold the version of this browser.
        if (navigator.userAgent.includes(`/${version}`)) continue;
        if (typeof version === "string" && /^\d+\.\d+[\w.+-]{0,30}$/.test(version)) {
          versions.push([`${name}.${key}`, version]);
          break;
        }
      }
    } catch {
      // A getter of the page that fails says nothing.
    }
  }
  return versions;
}

/** In the page: the elements that the DOM rules ask for. */
function readDom(rules) {
  const hits = [];
  for (const { name, selector, checks } of rules) {
    try {
      for (const element of [...document.querySelectorAll(selector)].slice(0, 5)) {
        const add = (pattern, value) =>
          hits.push({ name, selector, pattern, value: String(value).slice(0, 500) });
        if (checks.exists !== undefined) add(checks.exists, "");
        if (checks.text !== undefined) add(checks.text, element.textContent);
        for (const [key, p] of Object.entries(checks.attributes ?? {})) {
          if (element.hasAttribute(key)) add(p, element.getAttribute(key));
        }
        for (const [key, p] of Object.entries(checks.properties ?? {})) {
          const own = key.endsWith("*")
            ? Object.keys(element).some((k) => k.startsWith(key.slice(0, -1)))
            : element[key] !== undefined;
          if (own) add(p, "");
        }
      }
    } catch {
      // A selector that this browser does not accept.
    }
  }
  return hits;
}

/** In the page: how long until it opens another page itself, in ms, or null if it does not. */
function readRedirect() {
  const refresh = [...document.querySelectorAll("meta[http-equiv]")]
    .filter((m) => m.httpEquiv.toLowerCase() === "refresh")
    .map((m) => /^\s*([\d.]*)\s*[;,]\s*(?:url\s*=)?\s*\S/i.exec(m.content));
  if (refresh[0]) return Number(refresh[0][1]) * 1000;
  // An empty page with a script is mostly one that sends the visitor on.
  const empty = !document.body?.innerText.trim() && !document.querySelector("form, img, canvas, iframe");
  return empty && document.scripts.length ? 0 : null;
}

/** Wait until the page is shown that a visitor ends on. */
async function settle(tab) {
  for (let i = 0; i <= REDIRECTS; i++) {
    await tab.waitForLoadState("networkidle", { timeout: QUIET_MS }).catch(() => {});
    await tab.waitForLoadState("domcontentloaded", { timeout: QUIET_MS }).catch(() => {});
    const delay = await tab.evaluate(readRedirect).catch(() => 0); // it is leaving just now
    if (delay === null || delay > REDIRECT_MS) return;
    const left = await tab
      .waitForEvent("framenavigated", {
        predicate: (frame) => frame === tab.mainFrame(),
        timeout: delay + 3000,
      })
      .catch(() => null);
    if (!left) return;
  }
}

async function main([url, fingerprintsFile, scriptsFolder]) {
  const { chromium } = require("playwright-core");
  const { apps } = JSON.parse(fs.readFileSync(fingerprintsFile, "utf8"));
  for (const name of SKIPPED) delete apps[name];
  Object.assign(apps, JSON.parse(fs.readFileSync(path.join(__dirname, "own-fingerprints.json"), "utf8")).apps);
  const titles = readTitles(fs.readFileSync(path.join(__dirname, "page-titles.tsv"), "utf8"));
  const host = new URL(url).hostname;

  const browser = await chromium.launch({
    executablePath: process.env.VERS_BROWSER || undefined,
    args: ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
  });
  try {
    const context = await browser.newContext({
      userAgent: process.env.VERS_USER_AGENT || undefined,
      serviceWorkers: "block",
      acceptDownloads: false,
      ignoreHTTPSErrors: true, // a website with an expired certificate can still be examined
    });
    const tab = await context.newPage();
    await context.route("**/*", (route) => {
      const request = route.request();
      const leaves =
        request.isNavigationRequest() &&
        request.frame() === tab.mainFrame() &&
        new URL(request.url()).hostname !== host;
      const allowed = ["GET", "HEAD"].includes(request.method()) && !leaves;
      return allowed && request.resourceType() !== "media" ? route.continue() : route.abort();
    });
    context.on("page", (opened) => opened !== tab && opened.close().catch(() => {}));
    tab.on("dialog", (dialog) => dialog.dismiss().catch(() => {}));

    let answer; // of the page that is shown in the end
    const files = [];
    const cookieHeaders = [];
    tab.on("response", (response) => {
      const request = response.request();
      if (request.isNavigationRequest() && request.frame() === tab.mainFrame()) {
        cookieHeaders.push(response.headersArray().catch(() => []));
        if (response.status() < 300 || response.status() >= 400) answer = response;
      } else if (["script", "stylesheet"].includes(request.resourceType()) && response.ok()) {
        const type = request.resourceType();
        files.push(
          response.text().then(
            (text) => ({ type, url: response.url(), text: text.slice(0, MAX_TEXT) }),
            () => null,
          ),
        );
      }
    });

    await tab.goto(url, { waitUntil: "load", timeout: LOAD_MS }).catch((error) => {
      if (!answer) throw error; // a slow page can still be read
    });
    await settle(tab);
    if (!answer || new URL(tab.url()).hostname !== host) throw new Error("no page on this host");

    const loaded = (await Promise.all(files.slice(0, 2 * MAX_SCRIPTS))).filter(Boolean);
    const scripts = loaded.filter((f) => f.type === "script").slice(0, MAX_SCRIPTS);
    const parts = await Promise.all(
      namedScripts(scripts, host).map((address) =>
        context.request
          .get(address, { timeout: QUIET_MS, maxRedirects: 0 })
          .then(async (response) => {
            const isScript = /javascript/.test(response.headers()["content-type"] ?? "");
            return response.ok() && isScript
              ? { type: "script", url: address, text: (await response.text()).slice(0, MAX_TEXT) }
              : null;
          })
          .catch(() => null),
      ),
    );
    scripts.push(...parts.filter(Boolean));
    const globals = Object.values(apps).flatMap((app) => Object.keys(app.js ?? {}));
    const rules = Object.entries(apps).flatMap(([name, app]) =>
      Object.entries(app.dom ?? {}).map(([selector, checks]) => ({ name, selector, checks })),
    );
    const inPage = await tab.evaluate(() => ({
      html: document.documentElement.outerHTML,
      css: [...document.querySelectorAll("style")].map((s) => s.textContent).join("\n"),
      meta: [...document.querySelectorAll("meta[name], meta[property]")].map((m) => [
        (m.getAttribute("name") || m.getAttribute("property")).toLowerCase(),
        m.getAttribute("content") || "",
      ]),
      sources: [...document.querySelectorAll("script[src]")].map((s) => s.src),
      inline: [...document.querySelectorAll("script:not([src])")].map((s) => s.textContent),
    }));
    const headers = answer.headers();
    const setCookies = (await Promise.all(cookieHeaders)).flat();
    const page = {
      title: await tab.title(),
      headers: {
        ...headers,
        "set-cookie": setCookies
          .filter((h) => h.name.toLowerCase() === "set-cookie")
          .map((h) => h.value)
          .join("\n"),
      },
      cookies: (await context.cookies(tab.url())).map((c) => [c.name, c.value]),
      meta: inPage.meta,
      html: inPage.html.slice(0, MAX_TEXT),
      css: [inPage.css, ...loaded.filter((f) => f.type === "stylesheet").map((f) => f.text)]
        .join("\n")
        .slice(0, MAX_TEXT),
      scriptUrls: [...new Set([...inPage.sources, ...scripts.map((s) => s.url)])],
      scripts: [...scripts, { url: tab.url(), text: inPage.inline.join("\n").slice(0, MAX_TEXT) }],
      js: await tab.evaluate(readGlobals, [...new Set(globals)]),
      versions: await tab.evaluate(readVersions),
      dom: await tab.evaluate(readDom, rules),
    };
    const technologies = detect(apps, page, titles);

    fs.mkdirSync(scriptsFolder, { recursive: true });
    const saved = scripts.map((script, index) => {
      const file = `page_${index + 1}.js`;
      fs.writeFileSync(path.join(scriptsFolder, file), script.text);
      return { file, url: script.url };
    });
    process.stdout.write(JSON.stringify({ url: tab.url(), title: page.title, technologies, scripts: saved }) + "\n");
  } finally {
    await browser.close();
  }
}

if (require.main === module) {
  main(process.argv.slice(2)).then(
    () => process.exit(0),
    (error) => {
      process.stderr.write(`${String(error.message ?? error).split("\n")[0]}\n`);
      process.exit(1);
    },
  );
}

module.exports = { detect, namedScripts, parsePattern, readTitles, readVersion, titleOwner };
