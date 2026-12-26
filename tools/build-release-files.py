#!/usr/bin/env python3
"""Rebuild release-files.tsv: which releases of Moodle contain which copy of a public file.

    git clone --bare --filter=blob:none https://github.com/moodle/moodle.git moodle.git
    tools/build-release-files.py moodle.git > release-files.tsv

Only file ids are read from the repository, never file contents. Run it again after new
releases. PATHS was chosen so that together the files tell apart as many releases as
possible; most are scripts and styles that every Moodle page needs, so servers do not
block them.
"""

import re
import subprocess
import sys
from collections import defaultdict

OLDEST = (3, 5)
PATHS = """
theme/boost/style/moodle.css
media/player/videojs/amd/build/video-lazy.min.js
lib/amd/build/form-autocomplete.min.js
lib/requirejs/moodle-config.js
lib/form/amd/build/collapsesections.min.js
mod/scorm/module.js
lib/form/filemanager.js
report/progress/amd/build/completion_override.min.js
lib/editor/tiny/plugins/equation/amd/build/ui.min.js
mod/forum/amd/build/discussion_list.min.js
admin/environment.xml
security.txt
lib/upgrade.txt
""".split()


def git(repo: str, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", repo, *args], check=True, capture_output=True, text=True
    ).stdout


def main(repo: str) -> None:
    releases = sorted(
        tuple(map(int, tag[1:].split(".")))
        for tag in git(repo, "tag").split()
        if re.fullmatch(r"v\d+\.\d+\.\d+", tag)
    )
    found = defaultdict(list)  # (path, blob id) -> releases
    for release in releases:
        if release < OLDEST:
            continue
        version = ".".join(map(str, release))
        # Since 5.1 the web root is the folder public/.
        wanted = PATHS + [f"public/{p}" for p in PATHS]
        for line in git(repo, "ls-tree", f"v{version}", "--", *wanted).splitlines():
            meta, path = line.split("\t")
            found[path.removeprefix("public/"), meta.split()[2]].append(version)
    print("# Made by tools/build-release-files.py. Do not edit by hand.")
    print("# technology, path, git blob id of the file, releases that contain exactly this file")
    for (path, blob), versions in sorted(found.items(), key=lambda i: PATHS.index(i[0][0])):
        print("Moodle", f"/{path}", blob, ",".join(versions), sep="\t")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
