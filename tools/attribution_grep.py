#!/usr/bin/env python3
"""Attribution grep. Keeps out of the repo what the rules in CONTRIBUTING.md keep out.

Three things never enter the repo, in source, comments, strings, docs, file names, test names
or commit messages:
  - any name of the vendors, models, assistants or tools that helped write the code, and any
    attribution trailer on a commit;
  - the medical words hard rule 1 keeps out of the app;
  - a link to either of the two docs (the spec and the training plan are cited by name).

Modes:
  attribution_grep.py --staged          every staged file, contents and path (pre-commit)
  attribution_grep.py --all             every tracked file, contents and path (pre-push)
  attribution_grep.py --msg <file>      one commit message, trailers included (commit-msg)
  attribution_grep.py --log             every commit message behind HEAD (pre-push)
  attribution_grep.py --self-test       match the built-in known-bad sample, then exit

Exit status 1 on any match, 0 when clean, 2 on a usage error.

The term table below is rot13-encoded on purpose. A checker that spelled the banned words out
would itself be a file in the tree containing them, and would have to exempt itself, which is a
hole. Decode a row with `python3 -c 'import codecs;print(codecs.decode("...","rot13"))'`.

Each row is (rot13 of the term, label, match mode). A term is one or more whitespace-separated
words; the words are joined with `[-\\s]*` so a hyphenated, spaced or run-together spelling all
match. Mode `word` anchors both ends on a word boundary; mode `prefix` anchors the start only, so
inflections are caught too.

Deliberately absent: the bare words "model", "agent" and "assistant". The engine fits personal
models to each user's data, and the optional connector lets users bring their own assistant;
those words appear legitimately. The names that matter carry a vendor or product name.
"""
import codecs
import os
import re
import subprocess
import sys

TERMS = [
    ('pynhqr',           'vendor-name',       'word'),
    ('naguebcvp',        'vendor-name',       'word'),
    ('bchf',             'model-name',        'word'),
    ('fbaarg',           'model-name',        'word'),
    ('unvxh',            'model-name',        'word'),
    ('snoyr',            'model-name',        'word'),
    ('pbjbex',           'product-name',      'prefix'),
    ('pb nhguberq ol',   'commit-trailer',    'word'),
    ('pbcvybg',          'assistant-name',    'word'),
    ('pungtcg',          'assistant-name',    'word'),
    ('bcranv',           'assistant-name',    'word'),
    ('trzvav',           'assistant-name',    'word'),
    ('tebx',             'assistant-name',    'word'),
    ('nv trarengrq',     'assistant-phrase',  'word'),
    ('nv nffvfgrq',      'assistant-phrase',  'word'),
    ('nv jevggra',       'assistant-phrase',  'word'),
    ('trarengrq ol nv',  'assistant-phrase',  'word'),
    ('jevggra ol nv',    'assistant-phrase',  'word'),
    ('nv nffvfgnag',     'assistant-phrase',  'word'),
    ('ynathntr zbqry',   'assistant-phrase',  'word'),
    ('ynetr ynathntr',   'assistant-phrase',  'word'),
    ('yyz',              'assistant-phrase',  'word'),
    ('ntrag fqx',        'tool-name',         'word'),
    ('qvnorg',           'medical-word',      'prefix'),
    ('tyhpbfr',          'medical-word',      'word'),
    ('oybbq fhtne',      'medical-word',      'word'),
    ('vafhyva',          'medical-word',      'word'),
    ('xrgba',            'medical-word',      'prefix'),
    ('erzvffvba',        'medical-word',      'word'),
    ('n1p',              'medical-word',      'word'),
]

# Shapes rather than words. A link to a hosted doc: the two docs are cited by name only.
STRUCTURAL_SAMPLES = ['frr qbpf.tbbtyr.pbz/qbphzrag/q/k']

STRUCTURAL_TERMS = [
    (r"\bdocs\.google\.com\b", 'doc-link', 'hosted doc link'),
]

SKIP_DIRS = {".git", "build", "node_modules", "__pycache__", "Pods", ".expo", ".gradle"}
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def build_rules():
    """Compile the term table into (label, term, regex) triples."""
    rules = []
    for encoded, label, mode in TERMS:
        words = codecs.decode(encoded, "rot13").split()
        body = r"[-\s]*".join(re.escape(w) for w in words)
        tail = r"\w*" if mode == "prefix" else r"\b"
        rules.append((label, " ".join(words), re.compile(r"\b" + body + tail, re.IGNORECASE)))
    for pattern, label, name in STRUCTURAL_TERMS:
        rules.append((label, name, re.compile(pattern, re.IGNORECASE)))
    return rules


RULES = build_rules()


def scan_text(label_path, text, hits, kind="line"):
    """Record a hit for every rule that matches any line of text."""
    for lineno, line in enumerate(text.splitlines(), 1):
        for label, term, rx in RULES:
            m = rx.search(line)
            if m:
                hits.append((label_path, lineno if kind == "line" else 0,
                             label, term, m.group(0)))


def scan_path(path, hits):
    """A banned term in a file or directory name is a hit in its own right."""
    for label, term, rx in RULES:
        m = rx.search(path)
        if m:
            hits.append((path, 0, label, term, m.group(0)))


def read_lines(path):
    """Text of a file, or None when it is missing or binary."""
    full = path if os.path.isabs(path) else os.path.join(ROOT, path)
    if not os.path.isfile(full):
        return None
    with open(full, "rb") as f:
        data = f.read()
    if b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True,
                          errors="replace", check=True, cwd=ROOT).stdout


def staged_files():
    out = git("diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR")
    return [p for p in out.split("\0") if p]


def tracked_files():
    """Tracked files when a repository exists, otherwise a walk of the tree."""
    try:
        return [p for p in git("ls-files", "-z").split("\0") if p]
    except (subprocess.CalledProcessError, FileNotFoundError):
        found = []
        for base, dirs, names in os.walk(ROOT):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for n in names:
                found.append(os.path.relpath(os.path.join(base, n), ROOT))
        return sorted(found)


def scan_files(paths, hits):
    for path in paths:
        scan_path(path, hits)
        text = read_lines(path)
        if text is not None:
            scan_text(path, text, hits)


def scan_log(hits):
    try:
        out = git("log", "--format=%H%x1f%B%x1e")
    except subprocess.CalledProcessError:
        return  # no commits yet
    for record in out.split("\x1e"):
        if "\x1f" not in record:
            continue
        sha, body = record.split("\x1f", 1)
        scan_text(f"commit {sha.strip()[:12]}", body, hits)


def known_bad_sample():
    """A sample that must trip every rule, used by --self-test and the unit tests."""
    lines = [f"line {i}: " + codecs.decode(encoded, "rot13")
             for i, (encoded, _, _) in enumerate(TERMS, 1)]
    lines += [codecs.decode(s, "rot13") for s in STRUCTURAL_SAMPLES]
    return "\n".join(lines)


def report(hits, scope):
    if not hits:
        return 0
    print(f"attribution grep: blocked, banned text found in {scope}:", file=sys.stderr)
    seen = set()
    for path, lineno, label, term, matched in hits:
        key = (path, lineno, term)
        if key in seen:
            continue
        seen.add(key)
        where = f"{path}:{lineno}" if lineno else path
        print(f"  {where}  [{label}]  {matched!r}  (term: {term})", file=sys.stderr)
    print("The repo names no vendor, model or assistant, carries no attribution trailer, uses "
          "none of the medical words, and cites the docs by name, never by link. Reword the "
          "line, or rename the file.", file=sys.stderr)
    return 1


def main(argv):
    mode = argv[1] if len(argv) > 1 else "--staged"
    hits = []
    if mode == "--staged":
        scan_files(staged_files(), hits)
        return report(hits, "the staged changes")
    if mode == "--all":
        scan_files(tracked_files(), hits)
        return report(hits, "the tree")
    if mode == "--log":
        scan_log(hits)
        return report(hits, "the commit history")
    if mode == "--msg":
        if len(argv) < 3:
            print(__doc__)
            return 2
        text = read_lines(os.path.abspath(argv[2]))
        if text is None:
            print(f"attribution grep: cannot read message file {argv[2]}", file=sys.stderr)
            return 2
        # A commit message comment block is stripped by git and is not part of the message.
        body = "\n".join(l for l in text.splitlines() if not l.startswith("#"))
        scan_text("commit message", body, hits)
        return report(hits, "the commit message")
    if mode == "--self-test":
        scan_text("known-bad sample", known_bad_sample(), hits)
        expected = {" ".join(codecs.decode(e, "rot13").split()) for e, _, _ in TERMS}
        expected |= {name for _, _, name in STRUCTURAL_TERMS}
        missed = {t for _, _, _, t, _ in hits} ^ expected
        if missed:
            print(f"attribution grep: self-test FAILED, rules not matched: {sorted(missed)}",
                  file=sys.stderr)
            return 1
        print(f"attribution grep: self-test passed, {len(RULES)} rules all matched.")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
