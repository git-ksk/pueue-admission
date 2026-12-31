"""Select the lightweight workflow only for proven documentation changes."""
import os
import re
import subprocess

ROOT_DOCS = {b"README.md", b"CHANGELOG.md", b"CONTRIBUTING.md",
             b"SECURITY.md", b"CODE_OF_CONDUCT.md"}


def git(*args):
    return subprocess.check_output(["git", *args], timeout=60)


def docs_only(raw):
    # --raw -z --no-renames emits header/path pairs. Check deletions too.
    fields = raw.split(b"\0")
    if len(fields) < 3 or len(fields) % 2 != 1 or fields[-1]:
        return False
    for header, path in zip(fields[::2], fields[1::2]):
        if not re.fullmatch(rb":(?:100644|000000) (?:100644|000000) [0-9a-f]+ [0-9a-f]+ [AMD]", header):
            return False
        if path not in ROOT_DOCS and not (path.startswith(b"docs/") and path.endswith(b".md")):
            return False
    return True


def docs_base(event, ref, before, base):
    if event == "pull_request":
        # Compare the actual checkout of GitHub's merge against its base.
        if git("rev-parse", "HEAD^1").decode().strip() != base:
            return None
    elif event == "push" and ref.startswith("refs/heads/"):
        base = before
        if ref != "refs/heads/main":
            # A docs-only follow-up on an unmerged code branch still needs Mac CI.
            branch_base = git("merge-base", "origin/main", "HEAD").decode().strip()
            if before != "0"*40 and not changed_docs(before):
                return None
            base = branch_base
    else:
        return None
    return base if changed_docs(base) else None


def changed_docs(base):
    return (bool(re.fullmatch("[0-9a-f]{40}", base)) and base != "0"*40
            and docs_only(git("diff", "--raw", "-z", "--no-renames", base, "HEAD", "--")))


if __name__ == "__main__":
    try:
        result = docs_base(os.environ["GITHUB_EVENT_NAME"], os.environ["GITHUB_REF"],
                           os.environ.get("BEFORE", ""), os.environ.get("PR_BASE", ""))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        result = None
    print("docs_base=" + (result or ""))
