# ppf — past, present, future

Each kind of knowledge lives in one place:

- **past** lives in git: commit messages and PR text
- **present** lives in the code: names, types, tests, and the rules agents follow
- **future** lives in your tracker, pointing at the code, never the other way round

Comments and Markdown beside the code are copies, and nothing keeps a copy true.
`ppf.py` accepts the ones that exist today on a shrink-only oklist and fails on
every new or changed one. Agents may remove them, never add or reword them.

A fact the code cannot express is a link to its owner: a comment that is only a
URL, issue, RFC or CVE id passes. Anything else that has to stay is accepted in
review: `ppf.py comments --accept` adds it to the oklist, and CI passes the
growth only with `--accept-growth`, which it sets on a reviewer's signal such
as a label.

```sh
curl -fsSL https://github.com/lcorneliussen/ppf/releases/download/v0.1.0/ppf.py -o ppf.py
python3 ppf.py comments --init          # once: accept the comments you have
python3 ppf.py comments --base origin/main
python3 ppf.py markdown --base origin/main
python3 ppf.py --help
```

`ppf.py rules` prints what an agent does when it meets a copy or a
contradiction. Point at it from `AGENTS.md`, never copy it:

```md
Comments, docs and other copies: follow `python3 ppf.py rules`.
```

Settings live in `.ppf/config` (`comments.directive`, `comments.lang`,
`markdown.exempt`), written by `--init` from its flags and read on every run, so
CI and local runs call ppf the same way, without flags.

One file, Python 3.10+, no dependencies. Pin a release: updating is a
deliberate change to the version in your CI, never a surprise.
Comments: C#, Go, JavaScript, TypeScript, Python, shell (and `.env`), YAML,
Dockerfile, Terraform and Bicep; extensionless scripts by their `#!` line.
`comments.lang` narrows the check, by default it covers all of them. Markdown: any repository.
