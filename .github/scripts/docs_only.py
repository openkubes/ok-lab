"""Allow lightweight CI only for verified edits to existing documentation."""

import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import unquote, urlsplit


# Workspace and operator tests consume README, Day-0 and contract documents.
DOCS = {
    b"docs/wp9-17-scope-increment.md",
    b"docs/wp9-17-two-cluster-development.md",
}


def git(*args):
    return subprocess.check_output(["git", *args], stderr=subprocess.PIPE, timeout=30)


def commit(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value) or value == "0" * 40:
        raise ValueError("Invalid commit ID")
    return value


def only_edits(raw):
    # With rename detection off, a move includes a deletion or addition.
    if not raw.endswith(b"\0"):
        return False
    fields = raw[:-1].split(b"\0")
    return len(fields) % 2 == 0 and all(
        re.fullmatch(rb":100644 100644 [0-9a-f]+ [0-9a-f]+ M", metadata) and path in DOCS
        for metadata, path in zip(fields[::2], fields[1::2])
    )


def docs_base(event_name, event):
    """Return the verified base SHA, or None to run the complete suite."""
    try:
        if git("rev-parse", "--is-shallow-repository").strip() != b"false":
            return None
        head = git("rev-parse", "HEAD").decode().strip()
        if event_name == "pull_request":
            pr = event["pull_request"]
            if pr["base"]["ref"] != "main":
                return None
            base = commit(pr["base"]["sha"])
            source = commit(pr["head"]["sha"])
            parents = git("show", "-s", "--format=%P", head).decode().split()
            if parents != [base, source]:
                return None
        else:
            return None

        flags = ["--raw", "-z", "--no-renames", "--no-ext-diff", "--ignore-submodules=none"]
        if not only_edits(git("diff", *flags, base, head, "--")):
            return None
        # Reject code changes reverted on the PR branch.
        history = git("log", "--format=", "--diff-merges=first-parent", *flags, base + ".." + head, "--")
        return base if only_edits(history) else None
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return None


def check_docs(base):
    subprocess.run(["git", "diff", "--check", base, "HEAD", "--"], check=True, timeout=30)
    for name in git("diff", "--name-only", "-z", base, "HEAD", "--").split(b"\0")[:-1]:
        path = Path(name.decode())
        text = path.read_text(encoding="utf-8")
        if not text.strip() or "\0" in text:
            raise ValueError(f"{path}: expected nonempty Markdown")
        # Check inline local links and images without network requests.
        for target in re.findall(r"\]\(<?([^>\s)]+)", text):
            link = urlsplit(target)
            if link.scheme or link.netloc or not link.path:
                continue
            dest = (path.parent / unquote(link.path)).resolve()
            if not dest.is_relative_to(Path.cwd()) or not dest.exists():
                raise ValueError(f"{path}: missing local target {target!r}")


if __name__ == "__main__":
    try:
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
        base = docs_base(os.environ["GITHUB_EVENT_NAME"], event)
    except (OSError, KeyError, ValueError):
        base = None
    if base:
        check_docs(base)
        print("Documentation checks passed")
    else:
        print("Full CI selected")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        print("docs_only=" + ("true" if base else "false"), file=output)
