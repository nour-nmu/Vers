#!/usr/bin/env python3
"""Build page-titles.tsv: the titles by which the start page of a product names itself.

    python3 tools/build-page-titles.py <nuclei-templates folder> <fingerprints_data.json>

The titles come from the panel templates of nuclei-templates (MIT), which record for each
product how a search engine finds it. A title is kept when

* it contains the name of the product, so that "Login" or "Dashboard" never counts,
* only one product uses it, and
* NVD has CVEs for the vendor and product that the template gives.

New products are added to product-names.tsv, under a name made from the name of the template.
Read those names, and correct them in both files: a later run keeps the corrected ones.
Needs PyYAML.
"""

import json
import re
import sys
import time
import urllib.parse
import urllib.request
from collections import defaultdict
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent.parent
TITLE = re.compile(r'(?:http\.title:|title=|intitle:)\\?"([^"\\]+)')
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1&virtualMatchString="
# Read by hand: the title belongs to another product than the template says, or the "product"
# is a page of the operating system.
WRONG = {
    "adobe:connect", "apache:kafka", "apache:http_server", "busybox:busybox", "openvpn:openvpn",
    "microsoft:windows_server_2003", "oracle:database_server", "phpmailer_project:phpmailer",
    "redhat:enterprise_linux_server", "wso2:identity_server", "nextcloud:nextcloudpi",
    "x-wrt:luci", "kubernetes:kubernetes", "hashicorp:terraform", "oracle:peoplesoft_enterprise",
    "ibm:http_server", "php:php", "cubecoders:amp", "hydra_project:hydra", "adguard:adguard",
    "gitbook:gitbook", "servicenow:servicenow", "rapid7:metasploit", "posthog:posthog",
    "sap:successfactors",
}  # fmt: skip
# Titles that also belong to other products, or to the maker's other products.
AMBIGUOUS = {
    "nginx ui", "manageengine", "manageengine - admanager plus", "elasticsearch-sql client",
    "install concrete5",
}  # fmt: skip


def squash(text):
    return re.sub(r"[^a-z0-9]", "", text.lower())


def panels(folder):
    """(vendor:product, template name, titles) of every template that names a product."""
    for file in sorted(Path(folder, "http").rglob("*.yaml")):
        try:
            info = yaml.safe_load(file.read_text(encoding="utf-8"))["info"]
        except (yaml.YAMLError, KeyError, TypeError):
            continue
        meta = info.get("metadata") or {}
        vendor, product = meta.get("vendor"), meta.get("product")
        if not vendor or not product:
            continue
        queries = [meta.get(k) or [] for k in ("shodan-query", "fofa-query", "google-query")]
        text = "\n".join(str(q) for part in queries for q in ([part] if isinstance(part, str) else part))
        titles = {" ".join(t.lower().split()) for t in TITLE.findall(text)}
        words = [w for w in re.split(r"[\W_]+", product.lower()) if len(w) > 4]
        named = {
            t for t in titles
            if len(t) > 3 and (squash(product) in squash(t) or any(w in t for w in words))
        }  # fmt: skip
        if named:
            yield f"{vendor}:{product}", str(info["name"]), named


def display_name(name):
    """"Nagios XI Login Panel - Detect" is "Nagios XI"."""
    name = re.split(r" - | – ", name)[0]
    end = r"\s+(?:(?:admin|web|user)\s+)?(?:login|panel|detect(?:ion)?|page|dashboard|console|exposed|exposure|admin|installer|installation|portal|workflow|interface|web)\b.*$"
    return re.sub(end, "", name, flags=re.I).strip()


def has_cves(key):
    vendor, product = key.split(":")
    query = urllib.parse.quote(f"cpe:2.3:a:{vendor}:{product}")
    for attempt in range(5):
        try:
            with urllib.request.urlopen(NVD + query, timeout=60) as answer:
                return json.load(answer)["totalResults"] > 0
        except urllib.error.HTTPError as error:
            if error.code == 404:  # not a name that NVD accepts
                return False
        except OSError:
            pass
        time.sleep(6 * (attempt + 1))
    raise SystemExit(f"NVD did not answer for {key}")


def main(templates, fingerprints):
    names_file = HERE / "product-names.tsv"
    lines = names_file.read_text(encoding="utf-8").splitlines()
    rows = [line.split("\t") for line in lines if not line.startswith("#")]
    known = {f"{vendor}:{product}": name for name, vendor, product in rows}
    for name, app in json.loads(Path(fingerprints).read_text(encoding="utf-8"))["apps"].items():
        if app.get("cpe"):
            known.setdefault(":".join(app["cpe"].split(":")[3:5]), name)

    products, users = {}, defaultdict(set)
    for key, name, titles in panels(templates):
        if key in WRONG:
            continue
        old = products.setdefault(key, (known.get(key) or display_name(name), set()))
        old[1].update(titles)
        for title in titles:
            users[title].add(key)

    titles_out, added = [], []
    for key, (name, titles) in sorted(products.items()):
        own = sorted(t for t in titles - AMBIGUOUS if len(users[t]) == 1)
        if not own or not name or not has_cves(key):
            continue
        titles_out += [f"{title}\t{name}" for title in own]
        if key not in known:
            added.append("\t".join([name, *key.split(":")]))
        time.sleep(0.7)

    head = [line for line in lines if line.startswith("#")]
    body = sorted({*("\t".join(r) for r in rows), *added}, key=str.lower)
    names_file.write_text("\n".join([*head, *body]) + "\n", encoding="utf-8")
    (HERE / "page-titles.tsv").write_text(
        "# Titles by which the start page of a product names itself: title in lower case, technology.\n"
        "# Made by tools/build-page-titles.py from the panel templates of nuclei-templates (MIT).\n"
        + "\n".join(sorted(titles_out)) + "\n",
        encoding="utf-8",
    )  # fmt: skip
    print(f"{len(titles_out)} titles, {len(added)} new products")


if __name__ == "__main__":
    main(*sys.argv[1:])
