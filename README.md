# ppf — past, present, future

Each kind of knowledge lives in one place:

- **past** lives in git: commit messages and PR text
- **present** lives in the code: names, types, tests, and the rules agents follow
- **future** lives in your tracker, pointing at the code, never the other way round

Comments and Markdown beside the code are copies, and nothing keeps a copy true.
`ppf.py` compares the working tree with its base branch and fails on every
comment or Markdown line the base did not have. The ones that exist may stay and
may always be deleted; agents never add or reword them. There is no list to
commit, so nothing to prune and nothing for two pull requests to conflict on.

A fact the code cannot express is a link to its owner: a comment that is only a
URL, issue, RFC or CVE id passes. Anything else that has to stay is accepted in
review: CI passes `--accept` on a reviewer's signal, such as a label, and once
merged the comment is part of the base.

```sh
curl -fsSL https://github.com/lcorneliussen/ppf/releases/download/v0.4.0/ppf.py -o ppf.py
python3 ppf.py comments                  # compares with origin/HEAD
python3 ppf.py markdown --base origin/main
python3 ppf.py comments --list           # everything there is today
python3 ppf.py --help
```

The base is the merge base of `--base` and `HEAD`, so changes that only the base
branch made do not count. Comment texts are counted across the repository:
moving one to another file is not new, rewording it is.

In CI, compare a pull request with its base commit and a push with the previous
tip. A shallow clone needs only that one commit fetched:

```sh
git fetch --depth=1 origin "$BASE"
python3 ppf.py comments --base "$BASE"
```

`ppf.py rules` prints what an agent does when it meets a copy or a
contradiction. Point at it from `AGENTS.md`, never copy it:

```md
Comments, docs and other copies: follow `python3 ppf.py rules`.
```

Settings live in `.ppf/config`, one `<setting> = <value>` per line, repeated for
more values: `base`, `comments.directive`, `comments.lang`, `markdown.exempt`.
CI and local runs read the same file, so neither needs flags.

One file, Python 3.10+, no dependencies. Pin a release: updating is a
deliberate change to the version in your CI, never a surprise.
Comments: C#, Go, JavaScript, TypeScript, Python, shell (and `.env`), YAML,
Dockerfile, Terraform and Bicep; extensionless scripts by their `#!` line.
`comments.lang` narrows the check, by default it covers all of them. Markdown: any repository.
