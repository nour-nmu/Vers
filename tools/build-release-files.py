#!/usr/bin/env python3
"""Rebuild release-files.tsv: which releases of Moodle contain which copy of a public file.

    git clone --bare --filter=blob:none https://github.com/moodle/moodle.git moodle.git
    tools/build-release-files.py moodle.git > release-files.tsv

Only file ids are read from the repository, never file contents. Run it again after new
releases. PATHS was chosen so that the files together tell apart as many releases as
possible. The scripts alone separate every pair of releases that differ in a script at
all, because some servers block or change the stylesheet, .xml and .txt files.
"""

import re
import subprocess
import sys
from collections import defaultdict

OLDEST = (3, 5)
PATHS = """
theme/boost/style/moodle.css
admin/environment.xml
security.txt
lib/upgrade.txt
lib/amd/build/modal.min.js
lib/editor/tiny/plugins/equation/amd/build/ui.min.js
lib/amd/build/form-autocomplete.min.js
course/format/amd/build/local/content.min.js
lib/amd/build/paged_content_paging_bar.min.js
lib/form/filemanager.js
lib/form/amd/build/collapsesections.min.js
media/player/videojs/amd/build/video-lazy.min.js
comment/comment.js
lib/editor/atto/plugins/link/yui/build/moodle-atto_link-button/moodle-atto_link-button-debug.js
mod/scorm/module.js
lib/requirejs/moodle-config.js
mod/assign/feedback/editpdf/yui/build/moodle-assignfeedback_editpdf-editor/moodle-assignfeedback_editpdf-editor-debug.js
lib/editor/atto/plugins/equation/yui/build/moodle-atto_equation-button/moodle-atto_equation-button-debug.js
theme/boost/amd/build/drawers.min.js
lib/editor/atto/yui/build/moodle-editor_atto-editor/moodle-editor_atto-editor-debug.js
enrol/manual/amd/build/quickenrolment.min.js
lib/editor/tiny/amd/build/editor.min.js
mod/forum/amd/build/discussion_list.min.js
report/progress/amd/build/completion_override.min.js
lib/amd/build/tag.min.js
lib/yui/build/moodle-core-dragdrop/moodle-core-dragdrop-debug.js
lib/amd/build/templates.min.js
customfield/amd/build/form.min.js
lib/editor/tiny/amd/build/utils.min.js
lib/requirejs/require.js
mod/assign/amd/build/bulkactions/grading/bulk_actions.min.js
calendar/amd/build/calendar_filter.min.js
lib/amd/build/local/templates/loader.min.js
lib/h5p/js/h5p.js
mod/bigbluebuttonbn/amd/build/rooms.min.js
privacy/export_files/general.js
theme/boost/amd/build/loader.min.js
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
