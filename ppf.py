#!/usr/bin/env python3
"""ppf: past, present, future. Each lives in one place, never copied beside the code.

  past     -> git: commit messages and PR text
  present  -> the code: names, types, tests, rules agents follow
  future   -> the tracker: issues and plans that point at the code

Comments and Markdown beside the code are copies, and nothing keeps a copy
true. ppf accepts the ones that exist today on a shrink-only oklist and fails
on every new or changed one.

  ppf.py comments [--base <ref>]     fail on new or changed comments
                                     (C#, Go, JS/TS, Python, shell, YAML, Dockerfile,
                                      Terraform, Bicep)
  ppf.py markdown [--base <ref>]     fail on new or changed Markdown lines
  ppf.py <check> --init              accept what exists, once
  ppf.py <check> --prune             after deleting, moving or renaming
  ppf.py <check> --accept            add new items; growth needs a reviewer
  ppf.py rules                       the rules for agents, to point at from AGENTS.md
  ppf.py self-test
"""
import argparse
import bisect
import fnmatch
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict

STRING_START = re.compile(r'(\$*)(@?)(\$*)("+)')
WS = re.compile(r"\s+")
POINTER = re.compile(r"(https?://\S+|[\w.-]+/[\w.-]+#\d+|#\d+|RFC ?\d+|CVE-\d{4}-\d+)$", re.I)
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

def c_like(spec):
    """A lexer for a language described by spec, yielding (line, text) per comment.

    spec keys:
      line       line comment openers, e.g. ("//",)
      block      (open, close) pairs, e.g. (("/*", "*/"),)
      strings    (open, close, escapes, multiline, hole) per literal, where hole
                 opens code inside the literal that a matching } closes
      regex      True where a / in operand position starts a regex literal
      word_start characters after which a line comment opener counts (shell:
                 `$#` and `a#b` are not comments); any position when absent
      heredoc    True where <<WORD starts a literal that ends at a WORD line
      directive  regex for comments that are instructions to a tool, not prose
      generated  regex that marks a whole file as generated
    """
    strings = sorted(spec.get("strings", ()), key=lambda s: -len(s[0]))
    directive, generated = spec.get("directive"), spec.get("generated")

    def lex(src):
        if generated and generated.search(src):
            return
        newlines = [m.start() for m in re.finditer("\n", src)]
        for start, text in c_like_scan(src, spec, strings):
            if directive and directive.match(text):
                continue
            yield bisect.bisect_left(newlines, start) + 1, text

    return lex


REGEX_AFTER_WORD = {"return", "typeof", "case", "do", "else", "in", "of", "new",
                    "delete", "void", "throw", "yield", "await", "instanceof"}


def c_like_scan(src, spec, strings):
    n = len(src)
    i, prev, word = 0, "", ""
    holes, heredocs = [], []

    def literal(j, s):
        nonlocal prev, word
        end, hole = literal_end(src, j, s)
        if hole:
            holes.append([s, 0])
        prev, word = '"', ""
        return end

    while i < n:
        c = src[i]
        if c == "\n" and heredocs:
            i = heredoc_end(src, i + 1, heredocs)
            heredocs = []
            continue
        if c.isspace():
            i += 1
            continue
        if spec.get("heredoc") and src.startswith("<<", i) and not src.startswith("<<<", i):
            m = HEREDOC.match(src, i)
            if m:
                heredocs.append(m.group(2))
                i = m.end()
                prev, word = '"', ""
                continue
        if holes and c == "{":
            holes[-1][1] += 1
        elif holes and c == "}":
            if holes[-1][1] == 0:
                i = literal(i + 1, holes.pop()[0])
                continue
            holes[-1][1] -= 1
        end = comment_end(src, i, spec)
        if end:
            yield i, src[i:end]
            i = end
            continue
        s = next((s for s in strings if src.startswith(s[0], i)), None)
        if s:
            i = literal(i + len(s[0]), s)
            continue
        if (c == "/" and spec.get("regex")
                and (prev == "" or prev in "(,=:[!&|?{};+-*%<>~^" or word in REGEX_AFTER_WORD)):
            i = regex_end(src, i + 1)
            prev, word = '"', ""
            continue
        if c.isalnum() or c in "_$":
            j = i
            while j < n and (src[j].isalnum() or src[j] in "_$"):
                j += 1
            prev, word, i = "a", src[i:j], j
            continue
        prev, word = c, ""
        i += 1


HEREDOC = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_]\w*)\1")


def heredoc_end(src, i, words):
    """Skip the bodies of the heredocs opened on the line before i, in order."""
    for word in words:
        while i < len(src):
            j = src.find("\n", i)
            j = len(src) if j < 0 else j
            line, i = src[i:j], j + 1
            if line.strip() == word:
                break
    return min(i, len(src))


def comment_end(src, i, spec):
    starts = spec.get("word_start")
    for opener in spec.get("line", ()):
        if src.startswith(opener, i) and (starts is None or i == 0 or src[i - 1] in starts):
            j = src.find("\n", i)
            return len(src) if j < 0 else j
    for opener, closer in spec.get("block", ()):
        if src.startswith(opener, i):
            j = src.find(closer, i + len(opener))
            return len(src) if j < 0 else j + len(closer)
    return 0


def literal_end(src, i, s):
    """Scan a literal body from i: (index past its end, False) or (index inside a hole, True)."""
    _, close, escapes, multiline, hole = s
    n = len(src)
    while i < n:
        if escapes and src[i] == "\\":
            i += 2
            continue
        if src.startswith(close, i):
            return i + len(close), False
        if hole and src.startswith(hole, i):
            return i + len(hole), True
        if src[i] == "\n" and not multiline:
            return i, False
        i += 1
    return n, False


def regex_end(src, i):
    in_class = False
    while i < len(src):
        c = src[i]
        if c == "\\":
            i += 2
            continue
        if c == "\n":
            return i
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
        elif c == "/":
            return i + 1
        i += 1
    return len(src)


GO = {
    "line": ("//",),
    "block": (("/*", "*/"),),
    "strings": (("`", "`", False, True, None), ('"', '"', True, False, None),
                ("'", "'", True, False, None)),
    "directive": re.compile(r"//([a-z0-9]+:[a-z0-9]|line |extern |export |nolint\b)|// \+build"),
    "generated": re.compile(r"^// Code generated .* DO NOT EDIT\.$", re.M),
}

GO_CASES = [
    ('x := 1 // x', ["// x"]),
    ('/* a\n b */ var c int', ["/* a\n b */"]),
    ('s := "a // b /* c */" // x', ["// x"]),
    ('s := `a // b\n/* c */` // x', ["// x"]),
    ("r := '\"' // x", ["// x"]),
    ("r := '\\'' // x", ["// x"]),
    ('s := "\\"// no" // x', ["// x"]),
    ('q := 1/2 // x', ["// x"]),
    ('//go:build linux\n//go:embed a.txt\nvar a string // x', ["// x"]),
    ('// +build linux\n//nolint:errcheck\n//line a.go:1\n//nolint', []),
    ('//revive:disable\n//export F\n// go:build is prose\n// see: x', ["// go:build is prose", "// see: x"]),
    ('// Code generated by x. DO NOT EDIT.\n\npackage p // x', []),
]

PYTHON = {
    "line": ("#",),
    "strings": (('"""', '"""', True, True, None), ("'''", "'''", True, True, None),
                ('"', '"', True, False, None), ("'", "'", True, False, None)),
    "directive": re.compile(r"#!|#.*coding[:=]|# ?(type:|noqa|pragma|fmt:|pylint:|mypy:)"),
}

PYTHON_CASES = [
    ('a = 1  # x', ["# x"]),
    ('s = "a # b"  # x', ["# x"]),
    ("s = '''a\n# no\n'''  # x", ["# x"]),
    ('s = """a "" # no"""  # x', ["# x"]),
    ('s = r"\\"#"  # x', ["# x"]),
    ('s = f"{a}#"  # x', ["# x"]),
    ('#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\nimport a  # noqa', []),
    ('a = b  # type: int', []),
]

JAVASCRIPT = {
    "line": ("//",),
    "block": (("/*", "*/"),),
    "strings": (("`", "`", True, True, "${"), ('"', '"', True, False, None),
                ("'", "'", True, False, None)),
    "regex": True,
    "directive": re.compile(r"/// ?<reference|//\s*(@ts-|eslint-|prettier-ignore)"
                            r"|/\*\s*(eslint|global |istanbul|webpack|[#@]__PURE__)"),
}

JAVASCRIPT_CASES = [
    ('let a = 1; // x', ["// x"]),
    ('/** a\n * b */ function c() {}', ["/** a\n * b */"]),
    ('const s = "a // b"; // x', ["// x"]),
    ("const s = 'a /* b */'; // x", ["// x"]),
    ('const s = `a // ${b /* h */} ${`c // ${d}`} //no`; // x', ["/* h */", "// x"]),
    ('const s = `${ {a: 1}.a } // no`; // x', ["// x"]),
    ('const r = /\\/\\/[/]/g; // x', ["// x"]),
    ('if (/\\/\\//.test(a)) {} // x', ["// x"]),
    ('return /\\/\\//; // x', ["// x"]),
    ('const q = a / b / c; // x', ["// x"]),
    ('const q = (a) / 2; // x', ["// x"]),
    ('#!/usr/bin/env node\nconst a = this.#b; // x', ["// x"]),
    ('// @ts-ignore\n/* eslint-disable */\nx(/*#__PURE__*/ y()); // x', ["// x"]),
]

def line_lexer(scan, directive=None):
    def lex(src):
        for line, text in scan(src):
            if not (directive and directive.match(text)):
                yield line, text
    return lex


YAML_BLOCK = re.compile(r"(?:^|[:-])\s+[|>][0-9+-]*$|^[|>][0-9+-]*$")


def yaml_scan(src):
    block = None
    for n, line in enumerate(src.split("\n"), 1):
        indent = len(line) - len(line.lstrip(" "))
        if block is not None:
            if not line.strip() or indent > block:
                continue
            block = None
        code, at = yaml_split(line)
        if at is not None:
            yield n, line[at:].rstrip()
        if YAML_BLOCK.search(code.strip()):
            prefix = re.match(r"\s*(?:-\s+)*", code).group(0)
            keyed = ":" in code[len(prefix):]
            block = len(prefix) if keyed or len(prefix) == indent else len(prefix) - 2


def yaml_split(line):
    """(code, index of the comment or None): # after a space, outside quotes."""
    quote, last, j = None, "", 0
    while j < len(line):
        c = line[j]
        if quote == "'":
            if c == "'":
                if line.startswith("''", j):
                    j += 1
                else:
                    quote = None
        elif quote == '"':
            if c == "\\":
                j += 1
            elif c == '"':
                quote = None
        elif c in "'\"" and last in ("", ":", "-", "[", "{", ",", "?"):
            quote = c
        elif c == "#" and (j == 0 or line[j - 1] in " \t"):
            return line[:j], j
        if not quote and not c.isspace():
            last = c
        j += 1
    return line, None


def dockerfile_scan(src):
    for n, line in enumerate(src.split("\n"), 1):
        stripped = line.strip()
        if stripped.startswith("#"):
            yield n, stripped


SHELL = {
    "line": ("#",),
    "word_start": " \t\n;|&()",
    "strings": (("'", "'", False, True, None), ('"', '"', True, True, None)),
    "heredoc": True,
    "directive": re.compile(r"#!|#\s*shellcheck\s"),
}

SHELL_CASES = [
    ('echo a # x', ["# x"]),
    ('echo $# ${#a} a#b "c # d" \'e # f\' # x', ["# x"]),
    ('#!/bin/sh\n# shellcheck disable=SC2086\nf() { :; } # x', ["# x"]),
    ('cat <<EOF > a # x\n# not a comment\nEOF\necho b # y', ["# x", "# y"]),
    ("cat <<-'END'\n\t# no\n\tEND\n# z", ["# z"]),
    ('a=1;# x\nb=$((1<<2)) # y', ["# x", "# y"]),
    ('KEY=value # x\n# y\nURL="a#b"', ["# x", "# y"]),
]

YAML_DIRECTIVE = re.compile(r"#cloud-config$|#\s*(yamllint|yaml-language-server:|\$schema)")

YAML_CASES = [
    ('a: b # x', ["# x"]),
    ('a: b#c\nd: "e # f" # x\ng: \'h # i\' # y', ["# x", "# y"]),
    ("a: 'it''s # no' # x", ["# x"]),
    ('# yamllint disable\na: 1', []),
    ('#cloud-config\nname: a (b, #1) # x', ["#1) # x"]),
    ("run: |\n  # shell, block text\n  echo # no\nb: 1 # x", ["# x"]),
    ("- run: >-\n    # no\n  name: x # y\n# z", ["# y", "# z"]),
    ("a: don't # x", ["# x"]),
    ("- |\n  # no\n- b # x", ["# x"]),
]

DOCKERFILE_DIRECTIVE = re.compile(r"#\s*(syntax|escape|check)=")

DOCKERFILE_CASES = [
    ('# syntax=docker/dockerfile:1\nFROM a\n# x\nRUN echo "#no" # stays shell text', ["# x"]),
    ('  # y\nENV A=b#c', ["# y"]),
]

TERRAFORM = {
    "line": ("#", "//"),
    "block": (("/*", "*/"),),
    "strings": (('"', '"', True, False, "${"),),
    "heredoc": True,
    "directive": re.compile(r"(#|//)\s*(tflint-ignore|checkov:skip|trivy:ignore|tfsec:ignore)"),
}

TERRAFORM_CASES = [
    ('a = "b # c" # x\n// y\n/* z */', ["# x", "// y", "/* z */"]),
    ('a = "${b} // no" # x', ["# x"]),
    ('a = <<-EOT\n  # no\n  EOT\n# x', ["# x"]),
    ('# tflint-ignore: rule\na = 1', []),
]

BICEP = {
    "line": ("//",),
    "block": (("/*", "*/"),),
    "strings": (("\'\'\'", "\'\'\'", False, True, None), ("'", "'", True, False, "${")),
}

BICEP_CASES = [
    ("var a = 'b // c' // x", ["// x"]),
    ("var a = '${b /* h */}' // x", ["/* h */", "// x"]),
    ("var a = \'\'\'\n// no\n\'\'\' // x\n#disable-next-line r", ["// x"]),
]

LANGUAGES = {
    "bicep": (["*.bicep", "*.bicepparam"], c_like(BICEP), BICEP_CASES),
    "csharp": (["*.cs"], csharp_comments, CSHARP_CASES),
    "dockerfile": (["*Dockerfile", "*Dockerfile.*", "*.dockerfile"],
                   line_lexer(dockerfile_scan, DOCKERFILE_DIRECTIVE), DOCKERFILE_CASES),
    "go": (["*.go"], c_like(GO), GO_CASES),
    "javascript": (["*.js", "*.mjs", "*.cjs", "*.jsx"], c_like(JAVASCRIPT), JAVASCRIPT_CASES),
    "python": (["*.py", "*.pyi"], c_like(PYTHON), PYTHON_CASES),
    "shell": (["*.sh", "*.bash", "*.zsh", "*.env", "*.env.*"], c_like(SHELL), SHELL_CASES),
    "terraform": (["*.tf", "*.tfvars", "*.hcl"], c_like(TERRAFORM), TERRAFORM_CASES),
    "typescript": (["*.ts", "*.mts", "*.cts", "*.tsx"], c_like(JAVASCRIPT), []),
    "yaml": (["*.yml", "*.yaml"], line_lexer(yaml_scan, YAML_DIRECTIVE), YAML_CASES),
}

SHEBANGS = [
    (re.compile(r"#!.*\b(ba|z|da|k)?sh\b"), "shell"),
    (re.compile(r"#!.*\bpython"), "python"),
    (re.compile(r"#!.*\bnode\b"), "javascript"),
]

COMMENTS_ADVICE = """\
Why: a comment is a second copy of what the code says, and nothing keeps the
copy true. It goes stale the first time someone changes the code and not the
comment. So comments may only be removed, never added or reworded.

Delete these. Say it where it cannot drift:
  what the code does       -> names and types
  what it must keep doing  -> a test
  why it changed           -> the commit message and PR text
  what is still to do      -> an issue in the tracker

A fact the code cannot express, such as a platform or upstream quirk: link to
its owner instead. A comment that is only a link (URL, issue, RFC or CVE id)
passes. If a comment has to stay anyway, `--accept` adds it to the oklist and
the pull request needs a reviewer to accept that growth; agents never do."""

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

RULES = """\
ppf rules: one owner per fact. Every other copy is generated from it, points at
it, or is deleted.

Which source wins, highest first:
  1. running code and its tests
  2. contracts generated from the code (schemas, --help, references)
  3. git history (why it changed) and the tracker (what is still to do)
  4. comments, READMEs and docs
Prose never overrides code. Where they disagree, the code is right and the
prose is stale.

When you meet a copy or a contradiction:
  - Check it against the code. Fix the owner, delete the copy, then run
    `ppf.py <check> --prune`.
  - Never add a caveat explaining stale prose. Never edit only the copy.
  - State each agent rule once; replace a repeat with a pointer to it.

Where new knowledge goes:
  what the code does       -> names and types
  what it must keep doing  -> a test whose name says it
  why it changed           -> the commit message and PR text
  what is still to do      -> an issue in the tracker
  a fact the code cannot express (a platform or upstream quirk)
                           -> a comment that is only a link to its owner

Never write a new comment or Markdown line to explain code. If one has to stay
anyway, say so in the PR: `ppf.py <check> --accept` adds it, and only a
reviewer accepts that growth. Agents do not accept it themselves.
"""

CONFIG = ".ppf/config"
CONFIG_HEADER = """\
# ppf settings, read on every run so CI and local runs agree.
# One `<check>.<setting> = <value>` per line; repeat a setting for more values.
#   comments.lang, comments.directive, markdown.exempt
# A flag on the command line replaces that setting for one run.
"""


def normalise(text):
    return WS.sub(" ", text).strip()


def git_root():
    return subprocess.run(["git", "rev-parse", "--show-toplevel"], check=True,
                          capture_output=True, text=True).stdout.strip()


def tracked(globs):
    out = subprocess.run(["git", "ls-files", "-z", "--", *globs], check=True,
                         capture_output=True).stdout.decode()
    return sorted(p for p in out.split("\0") if p and os.path.isfile(p))


def comment_body(text):
    body = re.sub(r"^[/#*!]+", "", text)
    body = re.sub(r"\*+/$", "", body)
    return re.sub(r"(^|\s)\*(?=\s|$)", " ", body).strip()


def pointer_only(text):
    words = [w.strip(",;()<>") for w in re.sub(r"\bRFC (\d)", r"RFC\1", comment_body(text), flags=re.I).split()]
    return bool(words) and all(POINTER.match(w) for w in words if w)


def by_shebang():
    """Extensionless tracked scripts, keyed by the language their #! line names."""
    found = defaultdict(list)
    for path in tracked([]):
        if "." in os.path.basename(path):
            continue
        with open(path, "rb") as f:
            first = f.readline(200).decode("utf-8", "replace")
        for pattern, lang in SHEBANGS:
            if pattern.match(first):
                found[lang].append(path)
                break
    return found


def scan_comments(langs, directives=()):
    directives = [re.compile(d) for d in directives]
    scripts = by_shebang()
    found = []
    for lang in langs:
        globs, lexer, _ = LANGUAGES[lang]
        for path in tracked(globs) + scripts[lang]:
            with open(path, encoding="utf-8-sig", errors="replace") as f:
                src = f.read()
            for line, text in lexer(src):
                text = normalise(text)
                if not pointer_only(text) and not any(d.search(text) for d in directives):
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


def read_config():
    settings = defaultdict(list)
    if not os.path.exists(CONFIG):
        return settings
    with open(CONFIG, encoding="utf-8") as f:
        for n, raw in enumerate(f, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            key, sep, value = line.partition("=")
            if not sep:
                sys.exit(f"{CONFIG}:{n}: expected `<check>.<setting> = <value>`")
            settings[key.strip()].append(value.strip())
    return settings


def record_config(settings, given):
    """Append the settings given as flags that the config does not hold yet."""
    lines = [f"{key} = {v}\n" for key, values in given.items()
             if values and not settings.get(key) for v in values]
    if not lines:
        return
    fresh = not os.path.exists(CONFIG)
    os.makedirs(os.path.dirname(CONFIG), exist_ok=True)
    with open(CONFIG, "a", encoding="utf-8", newline="\n") as f:
        f.write(CONFIG_HEADER if fresh else "")
        f.writelines(lines)
    print(f"recorded {len(lines)} settings in {CONFIG}")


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
        f"# {noun.capitalize()} accepted by `ppf.py {command}`.\n"
        f"# This list shrinks. Delete {noun}, then run\n"
        f"#   ppf.py {command} --prune\n"
        f"# Do not add lines: {instead}\n"
        f"# Only a reviewer accepts growth (`ppf.py {command} --accept`, then --accept-growth in CI).\n"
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

    if args.accept:
        write_oklist(path, head, kept + [(p, t) for p, _, t in new])
        print(f"{path}: {len(oklist)} -> {len(kept) + len(new)} entries; added:")
        for p, line, text in new:
            print(f"  {p}:{line}: {text[:160]}")
        if new:
            print("The pull request now needs a reviewer to accept this growth.")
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
            if grown and args.accept_growth:
                print(f"{path} gained {sum(grown.values())} entries over {args.base},"
                      " accepted by a reviewer:")
            elif grown:
                failed = True
                print(f"{path} gained {sum(grown.values())} entries over {args.base}."
                      " Only a reviewer accepts growth (--accept-growth):")
            for text in sorted(grown):
                print(f"  + {text[:160]}")
            if grown:
                print()

    if failed:
        return 1
    print(f"{noun} ok: {len(found)} on the oklist, none new")
    return 0


POINTER_CASES = [
    ("// https://github.com/a/b/issues/1", True),
    ("# https://example.com/x, https://example.com/y", True),
    ("/* RFC 9110 */", True),
    ("// CVE-2024-1234", True),
    ("// owner/repo#12", True),
    ("/**\n * https://example.com/doc\n */", True),
    ("// see https://example.com", False),
    ("// macOS volumes ignore case: https://example.com", False),
    ("// #12 is why", False),
    ("//", False),
]


def self_test():
    failed = total = 0
    for text, want in POINTER_CASES:
        total += 1
        if pointer_only(normalise(text)) != want:
            failed += 1
            print(f"FAIL pointer {text!r}: want {want}")
    for lang, (_, lexer, cases) in LANGUAGES.items():
        for src, want in cases:
            total += 1
            got = [t for _, t in lexer(src)]
            if got != want:
                failed += 1
                print(f"FAIL {lang} {src!r}\n  want {want}\n  got  {got}")
    if failed:
        return 1
    print(f"self-test ok: {total} cases")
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
        p.add_argument("--accept-growth", action="store_true",
                       help="with --base: let the oklist grow, listing what a reviewer accepted")
        mode = p.add_mutually_exclusive_group()
        mode.add_argument("--prune", action="store_true", help="drop entries that are gone")
        mode.add_argument("--accept", action="store_true",
                          help="prune, and add the new items; a reviewer must accept the growth")
        mode.add_argument("--init", action="store_true", help="write the oklist from scratch, once")
        return p

    c = check("comments", ".ppf/comments.oklist", "fail on new or changed comments")
    c.add_argument("--lang", action="append", choices=sorted(LANGUAGES),
                   help="language to check, repeatable (default: all of them)")
    c.add_argument("--directive", action="append", default=[], metavar="REGEX",
                   help="a comment this matches is input to a tool, not prose; repeatable")
    m = check("markdown", ".ppf/markdown.oklist", "fail on new or changed Markdown lines")
    m.add_argument("--exempt", action="append", metavar="GLOB",
                   help=f"path or file-name glob to skip, repeatable (default: {' '.join(MARKDOWN_EXEMPT)})")
    sub.add_parser("rules", help="print the rules for agents working in this repository")
    sub.add_parser("self-test", help="run the lexer cases")
    return ap


def main(argv=None):
    args = parser().parse_args(argv)
    if args.check == "self-test":
        return self_test()
    if args.check == "rules":
        print(RULES, end="")
        return 0
    os.chdir(git_root())
    settings = read_config()
    if args.check == "comments":
        given = {"comments.lang": args.lang or [], "comments.directive": args.directive}
        langs = args.lang or settings["comments.lang"] or sorted(LANGUAGES)
        unknown = sorted(set(langs) - set(LANGUAGES))
        if unknown:
            sys.exit(f"{CONFIG}: unknown comments.lang {', '.join(unknown)}; known: {', '.join(sorted(LANGUAGES))}")
        directives = args.directive or settings["comments.directive"]
        if args.init:
            record_config(settings, given)
        return enforce(args, scan_comments(langs, directives), "comments",
                       "say it in names, types, tests, git or the tracker instead.", COMMENTS_ADVICE)
    if args.init:
        record_config(settings, {"markdown.exempt": args.exempt or []})
    exempts = args.exempt or settings["markdown.exempt"] or MARKDOWN_EXEMPT
    return enforce(args, scan_markdown(exempts), "Markdown lines",
                   "put what is into the code, what will be into the tracker.", MARKDOWN_ADVICE)


if __name__ == "__main__":
    sys.exit(main())
