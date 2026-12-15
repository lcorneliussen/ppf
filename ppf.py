#!/usr/bin/env python3
"""ppf: past, present, future. Each lives in one place, never copied beside the code.

  past     -> git: commit messages and PR text
  present  -> the code: names, types, tests, rules agents follow
  future   -> the tracker: issues and plans that point at the code

Comments and Markdown beside the code are copies, and nothing keeps a copy
true. ppf compares the working tree with its base branch and fails on every
comment or Markdown line the base did not have. Existing ones may stay, and
deleting them is always free; adding or rewording one needs a reviewer.

  ppf.py comments [--base <ref>]     fail on new or changed comments
                                     (C#, Elixir, Go, JS/TS, Python, Ruby, shell, YAML,
                                      Dockerfile, Terraform, Bicep)
  ppf.py markdown [--base <ref>]     fail on new or changed Markdown lines
  ppf.py <check> --accept            pass anyway; CI sets it on a reviewer's signal
  ppf.py <check> --list              every comment or line there is today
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
      heredoc    True where <<WORD starts a literal that ends at a WORD line, or
                 the pattern that opens one (WORD in its group 2)
      literal    function (src, i) giving the (start of the body, strings entry)
                 of a literal no fixed opener describes; the entry is None for a
                 literal that has no body, and its close may be a pattern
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
            m = (spec["heredoc"] if spec["heredoc"] is not True else HEREDOC).match(src, i)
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
        opened = spec["literal"](src, i) if "literal" in spec else None
        if opened:
            i, s = opened
            prev, word = '"', ""
            if s:
                i = literal(i, s)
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
            i += 1 if isinstance(close, re.Pattern) and src.startswith("\n", i + 1) else 2
            continue
        if isinstance(close, re.Pattern):
            m = close.match(src, i)
            if m:
                return m.end(), False
        elif src.startswith(close, i):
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

PERCENT_PAIRS = (("{", "}"), ("[", "]"), ("(", ")"), ("<", ">"), ("|", "|"), ("!", "!"))

RUBY = {
    "line": ("#",),
    "block": (("=begin", "\n=end"),),
    "strings": tuple((f"%{k}{o}", c, True, True, "#{" if k in "QWIr" or k == "" else None)
                     for k in ("", "q", "Q", "w", "W", "i", "I", "r", "s") for o, c in PERCENT_PAIRS)
               + (('"', '"', True, True, "#{"), ("`", "`", True, True, "#{"),
                  ("'", "'", True, True, None)),
    "regex": True,
    "heredoc": re.compile(r"<<[~-]?(['\"`]?)([A-Z_][A-Z0-9_]*)\1"),
    "directive": re.compile(r"#!|#\s*(-\*-|frozen_string_literal:|encoding:|coding:|warn_indent:"
                            r"|shareable_constant_value:|typed:|rubocop:|standard:|steep:|:nodoc:)"),
}

RUBY_CASES = [
    ('a = 1 # x', ["# x"]),
    ('s = "a # b #{c # h\n} d" # x', ["# h", "# x"]),
    ("s = 'a # b' # x", ["# x"]),
    ('s = "#{h["k"]}#" # x', ["# x"]),
    ('r = %r{a#b} # x\nw = %w[a #b] # y', ["# x", "# y"]),
    ('q = %q(a # (b) c) # x', ["# x"]),
    ('r = /a#b/ # x', ["# x"]),
    ('q = a / b # x', ["# x"]),
    ('sql = <<~SQL # x\n  # no\n  SQL\nb = 1 # y', ["# x", "# y"]),
    ('list << ITEM # x\n# y', ["# x", "# y"]),
    ('=begin\nno # no\n=end\na = 1 # x', ["=begin\nno # no\n=end", "# x"]),
    ('#!/usr/bin/env ruby\n# frozen_string_literal: true\n# -*- coding: utf-8 -*-\nx # rubocop:disable Foo', []),
    ('# typed: strict\nx # standard:disable Bar\ndef a; end # :nodoc:\n# z', ["# z"]),
]

ELIXIR_SIGIL = re.compile(r"~([a-z]|[A-Z][A-Z0-9]*)(\"\"\"|'''|[\[({<|/\"'])")
ELIXIR_CHAR = re.compile(r"\?(\\.|.)", re.S)
ELIXIR_HEREDOC_END = {q: re.compile(rf"\n[ \t]*{q}") for q in ('"""', "'''")}


def elixir_literal(src, i):
    if src[i] == "?" and not (i and (src[i - 1].isalnum() or src[i - 1] == "_")):
        m = ELIXIR_CHAR.match(src, i)
        return (m.end(), None) if m else None
    sigil = ELIXIR_SIGIL.match(src, i) if src[i] == "~" else None
    opener = sigil.group(2) if sigil else src[i:i + 3]
    if not sigil and opener not in ELIXIR_HEREDOC_END:
        return None
    close = ELIXIR_HEREDOC_END.get(opener) or dict(PERCENT_PAIRS).get(opener, opener)
    hole = None if sigil and sigil.group(1)[0].isupper() else "#{"
    return (sigil.end() if sigil else i + 3), (opener, close, True, True, hole)


ELIXIR = {
    "line": ("#",),
    "strings": (('"', '"', True, True, "#{"), ("'", "'", True, True, "#{")),
    "literal": elixir_literal,
    "directive": re.compile(r"#!|#\s*(credo:|sobelow_skip|coveralls-ignore|styler:|quokka:)"),
}

ELIXIR_CASES = [
    ('a = 1 # x', ["# x"]),
    ('s = "a # b #{c # h\n} d" # x', ["# h", "# x"]),
    ('s = "#{h["k"]}#" # x', ["# x"]),
    ('s = "#{%{a: "}"}.a} # no" # x', ["# x"]),
    ('c = \'a # #{b}\' # x', ["# x"]),
    ('[?#, ?", ?\', ?\\", ?\\\\] # x', ["# x"]),
    ('if ok?, do: valid?("#") # x', ["# x"]),
    ('r = ~r/#\\/#/ # x\nw = ~w[a #b]a # y', ["# x", "# y"]),
    ('s = ~s(a #{f(")")} # no) # x', ["# x"]),
    ('s = ~S(a #{ \\) # no) # x', ["# x"]),
    ('h = ~HTML|# no| # x', ["# x"]),
    ('@doc """\n# no\n    iex> """\n# no #{a # h\n}\n""" # x', ["# h", "# x"]),
    ('s = ~S"""\n# no #{\n\\\n""" # x', ["# x"]),
    ("s = '''\n# no\n  '''\n# x", ["# x"]),
    ('#!/usr/bin/env elixir\n# credo:disable-for-next-line\n# sobelow_skip ["XSS"]\na', []),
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
    "elixir": (["*.ex", "*.exs"], c_like(ELIXIR), ELIXIR_CASES),
    "go": (["*.go"], c_like(GO), GO_CASES),
    "javascript": (["*.js", "*.mjs", "*.cjs", "*.jsx"], c_like(JAVASCRIPT), JAVASCRIPT_CASES),
    "python": (["*.py", "*.pyi"], c_like(PYTHON), PYTHON_CASES),
    "ruby": (["*.rb", "*.rake", "*.gemspec", "*.ru", "*.jbuilder", "*.builder",
              "Gemfile", "*/Gemfile", "Rakefile", "*/Rakefile"], c_like(RUBY), RUBY_CASES),
    "shell": (["*.sh", "*.bash", "*.zsh", "*.env", "*.env.*"], c_like(SHELL), SHELL_CASES),
    "terraform": (["*.tf", "*.tfvars", "*.hcl"], c_like(TERRAFORM), TERRAFORM_CASES),
    "typescript": (["*.ts", "*.mts", "*.cts", "*.tsx"], c_like(JAVASCRIPT), []),
    "yaml": (["*.yml", "*.yaml"], line_lexer(yaml_scan, YAML_DIRECTIVE), YAML_CASES),
}

SHEBANGS = [
    (re.compile(r"#!.*\b(ba|z|da|k)?sh\b"), "shell"),
    (re.compile(r"#!.*\bpython"), "python"),
    (re.compile(r"#!.*\bruby\b"), "ruby"),
    (re.compile(r"#!.*\bnode\b"), "javascript"),
    (re.compile(r"#!.*\belixir\b"), "elixir"),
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
passes. If a comment has to stay anyway, say why in the pull request: only a
reviewer accepts it, and agents never do."""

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
  - Check it against the code. Fix the owner and delete the copy.
  - Never add a caveat explaining stale prose. Never edit only the copy.
  - State each agent rule once; replace a repeat with a pointer to it.

When you change code, delete the comments beside it that only explain it. Put
what is still worth knowing where new knowledge goes. A change that leaves
fewer comments than it found is a good one.

Where new knowledge goes:
  what the code does       -> names and types
  what it must keep doing  -> a test whose name says it
  why it changed           -> the commit message and PR text
  what is still to do      -> an issue in the tracker
  a fact the code cannot express (a platform or upstream quirk)
                           -> a comment that is only a link to its owner

Never write a new comment or Markdown line to explain code. If one has to stay
anyway, say so in the PR: only a reviewer accepts it. Agents do not accept it
themselves.
"""

CONFIG = ".ppf/config"


def normalise(text):
    return WS.sub(" ", text).strip()


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def git_root():
    return git("rev-parse", "--show-toplevel").decode().strip()


def decode(data):
    return data.decode("utf-8-sig", errors="replace")


class WorkTree:
    """The checked-out files git tracks, as they are on disk."""

    name = "the working tree"

    def __init__(self):
        out = git("ls-files", "-z").decode()
        self.paths = sorted(p for p in out.split("\0") if p and os.path.isfile(p))

    def read(self, paths):
        texts = {}
        for path in paths:
            with open(path, "rb") as f:
                texts[path] = decode(f.read())
        return texts


class Commit:
    """The files of one commit, read from git objects."""

    def __init__(self, ref):
        self.name = ref
        self.blobs = {}
        for entry in git("ls-tree", "-r", "-z", ref).decode().split("\0"):
            meta, _, path = entry.partition("\t")
            if path and meta.split()[1] == "blob":
                self.blobs[path] = meta.split()[2]
        self.paths = sorted(self.blobs)

    def read(self, paths):
        paths = list(paths)
        if not paths:
            return {}
        out = subprocess.run(["git", "cat-file", "--batch"], check=True, capture_output=True,
                             input="".join(f"{self.blobs[p]}\n" for p in paths).encode()).stdout
        texts, i = {}, 0
        for path in paths:
            end = out.index(b"\n", i)
            size = int(out[i:end].split()[2])
            texts[path] = decode(out[end + 1:end + 1 + size])
            i = end + 2 + size
        return texts


def matching(paths, globs):
    return [p for p in paths if any(fnmatch.fnmatchcase(p, g) for g in globs)]


def comment_body(text):
    body = re.sub(r"^[/#*!]+", "", text)
    body = re.sub(r"\*+/$", "", body)
    return re.sub(r"(^|\s)\*(?=\s|$)", " ", body).strip()


def pointer_only(text):
    words = [w.strip(",;()<>") for w in re.sub(r"\bRFC (\d)", r"RFC\1", comment_body(text), flags=re.I).split()]
    return bool(words) and all(POINTER.match(w) for w in words if w)


def by_shebang(tree):
    """Extensionless scripts, keyed by the language their #! line names."""
    found = defaultdict(list)
    bare = [p for p in tree.paths if "." not in os.path.basename(p)]
    for path, src in tree.read(bare).items():
        first = src[:200].partition("\n")[0]
        for pattern, lang in SHEBANGS:
            if pattern.match(first):
                found[lang].append(path)
                break
    return found


def scan_comments(tree, langs, directives=()):
    directives = [re.compile(d) for d in directives]
    scripts = by_shebang(tree)
    found = []
    for lang in langs:
        globs, lexer, _ = LANGUAGES[lang]
        for path, src in sorted(tree.read(matching(tree.paths, globs) + scripts[lang]).items()):
            for line, text in lexer(src):
                text = normalise(text)
                if not pointer_only(text) and not any(d.search(text) for d in directives):
                    found.append((path, line, text))
    return found


def exempt(path, patterns):
    base = os.path.basename(path)
    return any(fnmatch.fnmatchcase(path, p) or fnmatch.fnmatchcase(base, p) for p in patterns)


def scan_markdown(tree, patterns):
    found = []
    paths = [p for p in matching(tree.paths, ["*.md"]) if not exempt(p, patterns)]
    for path, src in sorted(tree.read(paths).items()):
        for n, raw in enumerate(src.splitlines(), 1):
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
                sys.exit(f"{CONFIG}:{n}: expected `<setting> = <value>`")
            settings[key.strip()].append(value.strip())
    return settings


def new_items(found, before):
    """The items in found that before does not account for.

    Texts are counted across the whole tree, so a move to another file is not
    new. Where a text did grow, the occurrences in files that already had it
    are matched first, so a fresh one is the one reported.
    """
    allowed = Counter(text for _, _, text in before)
    listed_paths = defaultdict(Counter)
    for path, _, text in before:
        listed_paths[text][path] += 1
    by_text = defaultdict(list)
    for item in found:
        by_text[item[2]].append(item)
    new = []
    for text, items in by_text.items():
        paths = listed_paths[text]
        first, rest = [], []
        for item in items:
            if paths[item[0]] > 0:
                paths[item[0]] -= 1
                first.append(item)
            else:
                rest.append(item)
        new += (first + rest)[allowed[text]:]
    return sorted(new)


def resolve_base(ref):
    """The merge base of ref and HEAD, so changes that only ref made do not count.

    In a shallow clone, or when HEAD is already the merge of a pull request
    into ref, there is no older merge base to find, and ref itself is used.
    """
    try:
        git("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    except subprocess.CalledProcessError:
        sys.exit(f"--base {ref}: no such commit here; fetch it first")
    try:
        return git("merge-base", ref, "HEAD").decode().strip()
    except subprocess.CalledProcessError:
        return ref


def default_base(settings):
    configured = settings.get("base")
    if configured:
        return configured[-1]
    try:
        git("rev-parse", "--verify", "--quiet", "origin/HEAD^{commit}")
        return "origin/HEAD"
    except subprocess.CalledProcessError:
        sys.exit("give --base <ref>, set `base = <ref>` in .ppf/config, or run"
                 " `git remote set-head origin --auto`")


def enforce(args, settings, scan, noun, advice):
    """Fail on items the working tree has that the base did not."""
    found = scan(WorkTree())
    if args.list:
        for p, line, text in found:
            print(f"{p}:{line}: {text[:160]}")
        print(f"{len(found)} {noun}")
        return 0

    ref = args.base or default_base(settings)
    before = scan(Commit(resolve_base(ref)))
    new = new_items(found, before)
    if not new:
        fewer = len(before) - len(found)
        print(f"{noun} ok: {len(found)} found, none new over {ref}"
              + (f", {fewer} fewer" if fewer > 0 else ""))
        return 0
    if args.accept:
        print(f"{len(new)} new {noun} over {ref}, accepted by a reviewer:")
        for p, line, text in new:
            print(f"  {p}:{line}: {text[:160]}")
        return 0
    print(f"{len(new)} new or changed {noun} over {ref}.\n{advice}\n")
    for p, line, text in new:
        print(f"  {p}:{line}: {text[:160]}")
    return 1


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

    def check(name, help):
        p = sub.add_parser(name, help=help)
        p.add_argument("--base", help="git ref to compare with; its merge base with HEAD is used"
                                      " (default: `base` in .ppf/config, else origin/HEAD)")
        mode = p.add_mutually_exclusive_group()
        mode.add_argument("--accept", action="store_true",
                          help="pass, listing the new items as accepted; for CI, on a reviewer's signal")
        mode.add_argument("--list", action="store_true", help="print every item found, and how many")
        return p

    c = check("comments", "fail on new or changed comments")
    c.add_argument("--lang", action="append", choices=sorted(LANGUAGES),
                   help="language to check, repeatable (default: all of them)")
    c.add_argument("--directive", action="append", default=[], metavar="REGEX",
                   help="a comment this matches is input to a tool, not prose; repeatable")
    m = check("markdown", "fail on new or changed Markdown lines")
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
        langs = args.lang or settings["comments.lang"] or sorted(LANGUAGES)
        unknown = sorted(set(langs) - set(LANGUAGES))
        if unknown:
            sys.exit(f"{CONFIG}: unknown comments.lang {', '.join(unknown)}; known: {', '.join(sorted(LANGUAGES))}")
        directives = args.directive or settings["comments.directive"]
        return enforce(args, settings, lambda tree: scan_comments(tree, langs, directives),
                       "comments", COMMENTS_ADVICE)
    exempts = args.exempt or settings["markdown.exempt"] or MARKDOWN_EXEMPT
    return enforce(args, settings, lambda tree: scan_markdown(tree, exempts),
                   "Markdown lines", MARKDOWN_ADVICE)


if __name__ == "__main__":
    sys.exit(main())
