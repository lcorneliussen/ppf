#!/usr/bin/env python3
"""ppf: past, present, future. Each lives in one place, never copied beside the code.

  past     -> git: commit messages and PR text
  present  -> the code: names, types, tests, rules agents follow
  future   -> the tracker: issues and plans that point at the code

Comments and Markdown beside the code are copies, and nothing keeps a copy
true. ppf accepts the ones that exist today on a shrink-only oklist and fails
on every new or changed one.

  ppf.py comments [--base <ref>]     fail on new or changed C# comments
  ppf.py markdown [--base <ref>]     fail on new or changed Markdown lines
  ppf.py <check> --init              accept what exists, once
  ppf.py <check> --prune             after deleting, moving or renaming
  ppf.py self-test
"""
import argparse
import fnmatch
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict

STRING_START = re.compile(r'(\$*)(@?)(\$*)("+)')
WS = re.compile(r"\s+")
KEEP = "keep:"
VERSION = "dev"


def csharp_comments(src):
    """Yield (line, text) for each comment in C# source.

    Skips string and char literals, including verbatim, interpolated and raw
    strings and format specifiers, and lexes interpolation holes as code, so a
    comment inside a hole is reported.
    """
    n = len(src)
    i, line = 0, 1
    holes = []

    def skip_string(j, kind):
        nonlocal line
        end, hole = csharp_string_end(src, j, kind)
        line += src.count("\n", j, end)
        if hole:
            holes.append([kind, 0, 0])
        return end

    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = src.find("\n", i)
            j = n if j < 0 else j
            yield line, src[i:j]
            i = j
        elif c == "/" and nxt == "*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            yield line, src[i:j]
            line += src.count("\n", i, j)
            i = j
        elif c == "'":
            j = i + 1
            while j < n and src[j] not in "'\n":
                j += 2 if src[j] == "\\" else 1
            i = j + 1
        elif c in '$@"':
            m = STRING_START.match(src, i)
            if not m:
                i += 1
                continue
            dollars = len(m.group(1)) + len(m.group(3))
            verbatim = bool(m.group(2))
            quotes = len(m.group(4))
            if quotes >= 3 and not verbatim:
                i = skip_string(m.end(), ("raw", quotes, dollars))
            elif quotes == 2 and not verbatim:
                i = m.end()
            else:
                style = "verbatim" if verbatim else "regular"
                i = skip_string(m.start(4) + 1, (style, dollars))
        elif c in "([" and holes:
            holes[-1][2] += 1
            i += 1
        elif c in ")]" and holes:
            holes[-1][2] -= 1
            i += 1
        elif (c == ":" and holes and holes[-1][1] == 0 and holes[-1][2] == 0
              and nxt != ":" and src[i - 1] != ":"):
            j = src.find("}", i)
            j = n if j < 0 else j
            line += src.count("\n", i, j)
            i = skip_string(j + 1, holes.pop()[0])
        elif c == "{" and holes:
            holes[-1][1] += 1
            i += 1
        elif c == "}" and holes:
            if holes[-1][1] == 0:
                kind = holes.pop()[0]
                i = skip_string(i + 1, kind)
            else:
                holes[-1][1] -= 1
                i += 1
        else:
            if c == "\n":
                line += 1
            i += 1


def csharp_string_end(src, i, kind):
    """Scan a string body from i: (index past its end, False) or (index inside a hole, True)."""
    n = len(src)
    if kind[0] == "raw":
        _, quotes, dollars = kind
        close = '"' * quotes
        while i < n:
            if src.startswith(close, i):
                return i + quotes, False
            if dollars and src[i] == "{":
                j = i
                while j < n and src[j] == "{":
                    j += 1
                if j - i >= dollars:
                    return j, True
                i = j
                continue
            i += 1
        return n, False
    style, dollars = kind
    while i < n:
        ch = src[i]
        if style == "regular" and ch == "\\":
            i += 2
            continue
        if ch == '"':
            if style == "verbatim" and src.startswith('""', i):
                i += 2
                continue
            return i + 1, False
        if style == "regular" and ch == "\n":
            return i, False
        if dollars and ch == "{":
            if src.startswith("{{", i):
                i += 2
                continue
            return i + 1, True
        i += 1
    return n, False


CSHARP_CASES = [
    ('int a; // x', ["// x"]),
    ('/* a\n b */ int c;', ["/* a\n b */"]),
    ('/// <summary>d</summary>', ["/// <summary>d</summary>"]),
    ('var s = "a // b /* c */";', []),
    ('var s = @"a ""//"" b";', []),
    ('var s = @""""; // x', ["// x"]),
    ('var s = $"{x /* h */} {{ // no }}";', ["/* h */"]),
    ('var s = $@"{"n // o"} ""//""";', []),
    ('var s = $"{d:dd//MM} // no"; // x', ["// x"]),
    ('var s = $"{(a ? b : /* h */ c)} //no"; // x', ["/* h */", "// x"]),
    ('var s = $"{global::X /* h */} //no"; // x', ["/* h */", "// x"]),
    ('var s = $"{f(n: /* h */ 1)} //no"; // x', ["/* h */", "// x"]),
    ('var s = $"{new[] { a, b }.Max():N0} //no"; // x', ["// x"]),
    ('var s = $"{a ? b : c /* fmt */}"; // x', ["// x"]),
    ('var s = $"{x is { Length: 0 } /* h */}"; // x', ["/* h */", "// x"]),
    ('var s = """\n raw // no " ""\n """; // x', ["// x"]),
    ('var s = $$"""{{y // h\n}} // no """; // x', ["// h", "// x"]),
    ("char a = '\"'; char b = '\\''; // x", ["// x"]),
    ('int q = 1/2; // x', ["// x"]),
]

LANGUAGES = {
    "csharp": (["*.cs"], csharp_comments, CSHARP_CASES),
}

COMMENTS_ADVICE = """\
Why: a comment is a second copy of what the code says, and nothing keeps the
copy true. It goes stale the first time someone changes the code and not the
comment. So comments may only be removed, never added or reworded.

Delete these. Say it where it cannot drift:
  what the code does       -> names and types
  what it must keep doing  -> a test
  why it changed           -> the commit message and PR text
  what is still to do      -> an issue in the tracker

The one exception is a comment starting `keep: <reason>` (`// keep: ...`).
Whether it stays is a reviewer's call; agents do not write one unless asked."""

MARKDOWN_ADVICE = """\
Why: Markdown beside the code is a second copy of it, and nothing keeps the
copy true. What is lives in the code; what was lives in git; what will be
lives in the tracker and points at the code, never the other way round.
So Markdown may only be removed, never added or reworded.

Delete these lines. Instead:
  how the code works       -> names, types and tests
  how it came to be        -> commit messages and PR text
  plans, designs, to-dos   -> the tracker
  rules for agents         -> AGENTS.md, as a rule or a pointer, never a description"""

MARKDOWN_EXEMPT = ["AGENTS.md", "CLAUDE.md", ".claude/*"]


def normalise(text):
    return WS.sub(" ", text).strip()


def git_root():
    return subprocess.run(["git", "rev-parse", "--show-toplevel"], check=True,
                          capture_output=True, text=True).stdout.strip()


def tracked(globs):
    out = subprocess.run(["git", "ls-files", "-z", "--", *globs], check=True,
                         capture_output=True).stdout.decode()
    return sorted(p for p in out.split("\0") if p and os.path.isfile(p))


def keep_marked(text):
    body = text.lstrip("/*! ")
    return body.startswith(KEEP) and body[len(KEEP):].strip() != ""


def scan_comments(lang):
    globs, lexer, _ = LANGUAGES[lang]
    found = []
    for path in tracked(globs):
        with open(path, encoding="utf-8-sig", errors="replace") as f:
            src = f.read()
        for line, text in lexer(src):
            text = normalise(text)
            if not keep_marked(text):
                found.append((path, line, text))
    return found


def exempt(path, patterns):
    base = os.path.basename(path)
    return any(fnmatch.fnmatch(path, p) or fnmatch.fnmatch(base, p) for p in patterns)


def scan_markdown(patterns):
    found = []
    for path in tracked(["*.md"]):
        if exempt(path, patterns):
            continue
        with open(path, encoding="utf-8-sig", errors="replace") as f:
            for n, raw in enumerate(f, 1):
                text = normalise(raw)
                if text:
                    found.append((path, n, text))
    return found


def parse_oklist(content):
    entries = []
    for raw in content.splitlines():
        if not raw or raw.startswith("#"):
            continue
        path, _, text = raw.partition("\t")
        entries.append((path, text))
    return entries


def read_oklist(path):
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        return parse_oklist(f.read())


def write_oklist(path, header, entries):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(header)
        for p, text in sorted(entries):
            f.write(f"{p}\t{text}\n")


def assign(found, oklist):
    """Match current items to oklist entries by text.

    Returns (kept, new): kept is the oklist --prune would write, new the items
    no entry covers. Occurrences in a file the oklist already names for that
    text are matched first, so a fresh item is the one reported.
    """
    allowed = Counter(text for _, text in oklist)
    listed_paths = defaultdict(Counter)
    for path, text in oklist:
        listed_paths[text][path] += 1
    by_text = defaultdict(list)
    for item in found:
        by_text[item[2]].append(item)
    kept, new = [], []
    for text, items in by_text.items():
        budget = allowed[text]
        paths = listed_paths[text]
        first, rest = [], []
        for item in items:
            if paths[item[0]] > 0:
                paths[item[0]] -= 1
                first.append(item)
            else:
                rest.append(item)
        for item in first + rest:
            if budget > 0:
                budget -= 1
                kept.append((item[0], text))
            else:
                new.append(item)
    return kept, sorted(new)


def base_oklist(ref, path):
    res = subprocess.run(["git", "show", f"{ref}:{path}"], capture_output=True)
    if res.returncode != 0:
        return None
    return parse_oklist(res.stdout.decode("utf-8"))


def header(noun, command, instead):
    return (
        f"# Existing {noun} accepted by `ppf.py {command}`.\n"
        f"# This list only shrinks. Delete {noun}, then run\n"
        f"#   ppf.py {command} --prune\n"
        f"# Never add lines: {instead}\n"
    )


def enforce(args, found, noun, instead, advice):
    """The shrink-only oklist check. found holds (path, line, text) for every item."""
    path, command = args.oklist, args.check
    head = header(noun, command, instead)
    if args.init:
        if os.path.exists(path):
            sys.exit(f"{path} exists; it only shrinks (--prune), it is never regenerated")
        write_oklist(path, head, [(p, t) for p, _, t in found])
        print(f"wrote {path}: {len(found)} {noun}")
        return 0

    oklist = read_oklist(path)
    if oklist is None:
        sys.exit(f"{path} is missing; run `ppf.py {command} --init` once to accept what exists")
    kept, new = assign(found, oklist)

    if args.prune:
        write_oklist(path, head, kept)
        print(f"{path}: {len(oklist)} -> {len(kept)} entries")
        if new:
            print(f"{len(new)} {noun} are not on the oklist and were not added; delete them")
        return 0

    failed = False
    if new:
        failed = True
        print(f"{len(new)} new or changed {noun}.\n{advice}\n")
        for p, line, text in new:
            print(f"  {p}:{line}: {text[:160]}")
        print()

    if sorted(kept) != sorted(oklist):
        failed = True
        gone = sum((Counter(t for _, t in oklist) - Counter(t for _, t in kept)).values())
        why = f"{gone} listed {noun} are gone" if gone else f"{noun} moved to another file"
        print(f"{path} is out of date ({why}). Run:\n  ppf.py {command} --prune\n")

    if args.base:
        before = base_oklist(args.base, path)
        if before is None:
            print(f"note: {args.base} has no {path}; skipping the grow check")
        else:
            grown = Counter(t for _, t in oklist) - Counter(t for _, t in before)
            if grown:
                failed = True
                print(f"{path} gained {sum(grown.values())} entries over {args.base}."
                      " The list only shrinks:")
                for text in sorted(grown):
                    print(f"  + {text[:160]}")
                print()

    if failed:
        return 1
    print(f"{noun} ok: {len(found)} on the oklist, none new")
    return 0


def self_test():
    failed = total = 0
    for lang, (_, lexer, cases) in LANGUAGES.items():
        for src, want in cases:
            total += 1
            got = [t for _, t in lexer(src)]
            if got != want:
                failed += 1
                print(f"FAIL {lang} {src!r}\n  want {want}\n  got  {got}")
    if failed:
        return 1
    print(f"lexer ok: {total} cases")
    return 0


def parser():
    ap = argparse.ArgumentParser(prog="ppf.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=f"ppf {VERSION}")
    sub = ap.add_subparsers(dest="check", required=True)

    def check(name, oklist, help):
        p = sub.add_parser(name, help=help)
        p.add_argument("--base", help="git ref whose oklist this one may not grow past")
        p.add_argument("--oklist", default=oklist, help=f"default: {oklist}")
        mode = p.add_mutually_exclusive_group()
        mode.add_argument("--prune", action="store_true", help="drop entries that are gone")
        mode.add_argument("--init", action="store_true", help="write the oklist from scratch, once")
        return p

    c = check("comments", ".ppf/comments.oklist", "fail on new or changed comments")
    c.add_argument("--lang", choices=sorted(LANGUAGES), default="csharp")
    m = check("markdown", ".ppf/markdown.oklist", "fail on new or changed Markdown lines")
    m.add_argument("--exempt", action="append", metavar="GLOB",
                   help=f"path or file-name glob to skip, repeatable (default: {' '.join(MARKDOWN_EXEMPT)})")
    sub.add_parser("self-test", help="run the lexer cases")
    return ap


def main(argv=None):
    args = parser().parse_args(argv)
    if args.check == "self-test":
        return self_test()
    os.chdir(git_root())
    if args.check == "comments":
        return enforce(args, scan_comments(args.lang), "comments",
                       "a new comment needs `keep: <reason>` instead.", COMMENTS_ADVICE)
    return enforce(args, scan_markdown(args.exempt or MARKDOWN_EXEMPT), "Markdown lines",
                   "put what is into the code, what will be into the tracker.", MARKDOWN_ADVICE)


if __name__ == "__main__":
    sys.exit(main())
