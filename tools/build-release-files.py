#!/usr/bin/env python3
"""Rebuild release-files.tsv: which releases of a product contain which copy of a public file.

    tools/build-release-files.py <work folder> > release-files.tsv

Clones the repositories of tools/products.tsv into the work folder, or updates the ones that
are there. Only file names and ids are read from them, never file contents. Run it again after
new releases.

For each product it chooses the few files that together tell apart the most releases. Scripts
come first, because some servers block or change stylesheets, .xml and .txt files. It fits only
products whose repository holds the files as a website serves them.
"""

import re
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

NEWEST = 300  # releases of each product
SCRIPTS, ALL = 24, 40  # files of each product: at most so many scripts, and in all
TAG = re.compile(r"(?:v|release[-_/]|rel_)?(\d+(?:[._-]\d+){1,3})", re.I)
PUBLIC = re.compile(r"\.(js|css|svg|txt|html|png|gif|ico|xml|md|json)$")
HIDDEN = re.compile(r"(^|/)(\.[^/]*|tests?|spec|node_modules|build|docs?|config|private)/|(^|/)(\.|(composer|package|package-lock)\.json$)")


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", repo, *args], check=True, capture_output=True, text=True
    ).stdout


def number(version: str) -> tuple[int, ...]:
    return tuple(map(int, version.split(".")))


def read_releases(repo: Path, folder: str, prefix: str) -> dict[str, dict[str, str]]:
    """{release: {public path: id of the file}}, oldest release first."""
    tags = {}
    for tag in git(repo, "tag").split():
        if match := TAG.fullmatch(tag):
            version = re.sub("[_-]", ".", match[1])
            if number(version)[0] < 1900:  # not a date
                tags[version] = tag
    releases = {}
    for version in sorted(tags, key=number)[-NEWEST:]:
        files = {}
        for line in git(repo, "ls-tree", "-r", tags[version]).splitlines():
            meta, path = line.split("\t")
            # Newer Moodle releases have their web root in public/.
            if folder and not path.startswith(folder):
                continue
            path = path.removeprefix(folder)
            if repo.name == "Moodle.git":
                path = path.removeprefix("public/")
            if PUBLIC.search(path) and not HIDDEN.search(path):
                files[prefix + path] = meta.split()[2]
        if files:
            releases[version] = files
    return releases


def choose_files(releases: dict[str, dict[str, str]]) -> list[str]:
    """The files that together tell apart the most releases.

    A second round adds other files that do the same, because a website can change or block some.
    """
    count = Counter(path for files in releases.values() for path in files)
    paths = [
        path
        for path, n in count.items()
        if n >= 5 and len({files.get(path) for files in releases.values()}) > 2
    ]
    chosen: list[str] = []
    for _ in range(2):
        this_round: list[str] = []
        for scripts_only, limit in ((True, SCRIPTS), (False, ALL)):
            candidates = [
                p for p in paths if p not in chosen and (not scripts_only or p.endswith(".js"))
            ]
            groups = [list(releases)]
            for path in this_round:
                groups = split(releases, groups, path)
            while groups and candidates and len(chosen) + len(this_round) < limit:
                gain = {p: sum(len({releases[v].get(p) for v in g}) - 1 for g in groups) for p in candidates}
                best = max(gain, key=gain.__getitem__)
                if not gain[best]:
                    break
                this_round.append(best)
                groups = split(releases, groups, best)
        chosen += this_round
    return chosen


def split(releases, groups, path):
    """The groups of releases that are still alike when `path` is compared too."""
    result = []
    for group in groups:
        alike = defaultdict(list)
        for version in group:
            alike[releases[version].get(path)].append(version)
        result += [g for g in alike.values() if len(g) > 1]
    return result


def main(work: Path) -> None:
    print("# Made by tools/build-release-files.py. Do not edit by hand.")
    print("# technology, path, git blob id of the file, releases that contain exactly this file")
    for line in Path(__file__).with_name("products.tsv").read_text().splitlines():
        if line.startswith("#"):
            continue
        name, source, folder, prefix = (line.split("\t") + ["", ""])[:4]
        repo = work / f"{name.replace(' ', '')}.git"
        if repo.exists():
            git(repo, "fetch", "-q", "--tags", "origin")
        else:
            url = f"https://github.com/{source}.git"
            git(work, "clone", "-q", "--bare", "--filter=blob:none", url, repo.name)
        releases = read_releases(repo, folder, prefix)
        chosen = choose_files(releases)
        alone = Counter(tuple(files.get(p) for p in chosen) for files in releases.values())
        exact = sum(n == 1 for n in alone.values())
        print(f"{name}: {len(releases)} releases, {len(chosen)} files, {exact} releases stand alone", file=sys.stderr)
        for path in chosen:
            copies = defaultdict(list)
            for version, files in releases.items():
                if path in files:
                    copies[files[path]].append(version)
            for blob, versions in copies.items():
                print(name, f"/{path}", blob, ",".join(versions), sep="\t")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(Path(sys.argv[1]))
