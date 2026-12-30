#!/usr/bin/env python3
"""Which Sigma rules carry an exception that the attacker can make true by typing?

A rule's condition often ends in "and not filter": the rule stays silent where the filter matches. Where every condition of
such a filter looks at the command line (or at a script's text) and asks only that some text is in it, whoever starts the
process can type that text and the rule stays silent. This lists those rules and blocks. It reads rule files and runs nothing.

    python3 typed_filters.py PATH_TO_A_CHECKOUT_OF_SIGMA            prints a summary
    python3 typed_filters.py PATH_TO_A_CHECKOUT_OF_SIGMA --csv out.csv
    python3 typed_filters.py YOUR_OWN_RULES --known accepted.csv --fail     for a build: fails on a block that is not in accepted.csv

A folder that is not laid out like SigmaHQ's is read whole: every .yml and .yaml file under it that holds a rule.

What it flags: a block that the condition negates, where one alternative of the block asks nothing but that some text is in,
or at the end of, CommandLine, ScriptBlockText, ContextInfo or Payload (or a pattern not tied to both ends). Where the condition
negates several blocks together, "not (a and b)", all of them have to be of that kind.
In two more columns, blocks that typing satisfies only if something else holds too:
  typed_same_program  the block also names a program (Image, OriginalFileName). It holds unless the attack runs that very
                      program, which it does where the rule is about that program.
  typed_elsewhere     the text has to be in the parent's command line, which is the attacker's only where the parent is his
                      too; or the block is a list of bare words, looked for anywhere in the event, and what the attacker
                      writes of an event depends on the log.
What it leaves alone: a block that needs a field the attacker does not write (the parent's image, a signer, a hash), and a
block that needs the command to start in a certain way or to be exactly something.

Python 3.9 or newer and PyYAML.
"""
import argparse
import csv
import fnmatch
import os
import re
import sys

import yaml

TYPED = {"commandline", "scriptblocktext", "contextinfo", "payload"}
PARENT = {"parentcommandline"}
PROGRAM = {"image", "originalfilename"}
COLUMNS = ("typed", "typed_same_program", "typed_elsewhere")
FOLDERS = ("rules", "rules-emerging-threats", "rules-threat-hunting", "rules-compliance", "rules-dfir", "rules-placeholder")
_TOKEN = re.compile(r"\(|\)|[^\s()]+")
_ANCHORED = re.compile(r"^(\(\?\w+\))?\^.*(?<!\\)\$$", re.S)


def parse(condition, names):
    """A condition as a tree: ("block", name), ("not", tree), ("and", [trees]) or ("or", [trees]). "1 of x*" becomes an "or" and
    "all of x*" an "and" over the blocks the pattern names. What follows a "|" (an old-style count) is not read."""
    tokens = _TOKEN.findall(str(condition).split(" | ")[0])
    at = [0]

    def word():
        return tokens[at[0]].lower() if at[0] < len(tokens) else ""

    def matching(pattern):
        return list(names) if pattern == "them" else [n for n in names if fnmatch.fnmatchcase(n, pattern)]

    def one():
        if word() == "not":
            at[0] += 1
            return ("not", one())
        if word() == "(":
            at[0] += 1
            inner = either()
            at[0] += 1                                                 # the closing bracket
            return inner
        if word() in ("1", "all", "any") and at[0] + 2 < len(tokens) and tokens[at[0] + 1].lower() == "of":
            how, pattern = word(), tokens[at[0] + 2]
            at[0] += 3
            return ("and" if how == "all" else "or", [("block", n) for n in matching(pattern)])
        name = tokens[at[0]] if at[0] < len(tokens) else ""
        at[0] += 1
        return ("block", name)

    def both():
        parts = [one()]
        while word() == "and":
            at[0] += 1
            parts.append(one())
        return parts[0] if len(parts) == 1 else ("and", parts)

    def either():
        parts = [both()]
        while word() == "or":
            at[0] += 1
            parts.append(both())
        return parts[0] if len(parts) == 1 else ("or", parts)

    return either()


def silenced_by(tree, can):
    """The blocks that, made true, make this condition false, or None where no set of them does. `can(name)` says whether a block
    can be made true. Adding text can make a block true and never false, so "not x" turns false where x can be made true;
    "not (a and b)" needs both; and where a condition is "this or that", each side is looked at by itself, because which side
    caught the attack is not known here."""
    def union(found):
        out = set()
        for f in found:
            out |= f
        return out

    def true(t):
        kind, rest = t
        if kind == "block":
            return {rest} if can(rest) else None
        if kind == "not":
            return false(rest)
        found = [true(x) for x in rest]
        if kind == "and":
            return union(found) if found and all(f is not None for f in found) else None
        found = [f for f in found if f is not None]
        return union(found) if found else None

    def false(t):
        kind, rest = t
        if kind == "block":
            return None
        if kind == "not":
            return true(rest)
        found = [f for f in (false(x) for x in rest) if f is not None]
        return union(found) if found else None

    return false(tree)


def silencing_sets(tree, can, most=24):
    """The same, kept apart: each entry is a set of blocks that silence the condition when all of them are made true together.
    "not a" gives {a}, "not (a or b)" gives {a} and {b}, and "not (a and b)" gives the one set {a, b}."""
    def true(t):
        kind, rest = t
        if kind == "block":
            return [frozenset([rest])] if can(rest) else []
        if kind == "not":
            return false(rest)
        found = [true(x) for x in rest]
        if kind == "or":
            return [f for one in found for f in one][:most]
        sets = [frozenset()] if found else []
        for one in found:                                              # every part has to be made true: one way of each, together
            sets = [a | b for a in sets for b in one][:most]
        return sets

    def false(t):
        kind, rest = t
        if kind == "block":
            return []
        if kind == "not":
            return true(rest)
        return [f for x in rest for f in false(x)][:most]

    return list(dict.fromkeys(false(tree)))


def _typed_only(body, more=()):
    """True where this alternative of a block can be made true by adding text to a command or a script and by nothing else.
    `more` allows further ways: "program" (the attack runs the program the block names), "parent" (the text is in the
    parent's command line), "words" (the block is bare words, looked for anywhere in the event)."""
    if not isinstance(body, dict):
        return "words" in more
    typed = False
    for key, value in body.items():
        field, *how = [x.strip().lower() for x in str(key).split("|")]
        if value is None or "exists" in how:
            return False
        if "program" in more and field in PROGRAM:
            continue
        if field not in TYPED and not ("parent" in more and field in PARENT):
            return False
        values = value if isinstance(value, list) else [value]
        if "re" in how:
            if any(_ANCHORED.match(str(v)) for v in values):
                return False
        elif not {"contains", "endswith"} & set(how):
            return False                                              # equal to, or starts with: not reached by adding text
        typed = True
    return typed


def typed_blocks(detection, condition=None):
    """The blocks of one detection that silence it when typing makes them true, as three lists: by typing alone; the further
    ones where the attack also runs the program a block names; the further ones through the parent's command line or bare words."""
    names = [str(k) for k in detection if k != "condition"]
    conditions = detection.get("condition") if condition is None else condition

    def can(more):
        def answer(name):
            body = detection.get(name)
            if isinstance(body, list) and not any(isinstance(a, dict) for a in body):
                return "words" in more                                 # a list of bare words
            return any(_typed_only(a, more) for a in (body if isinstance(body, list) else [body]))
        return answer

    found = [set(), set(), set()]
    for c in conditions if isinstance(conditions, list) else [conditions]:
        tree = parse(c, names)
        for n, more in enumerate(((), ("program",), ("program", "parent", "words"))):
            found[n] |= silenced_by(tree, can(more)) or set()
    return sorted(found[0]), sorted(found[1] - found[0]), sorted(found[2] - found[1] - found[0])


def rules(root):
    """Every rule file under the rule folders of a checkout, or under the folder itself where it has none of them: (path, rule)."""
    tops = [f for f in FOLDERS if os.path.isdir(os.path.join(root, f))] or [""]
    for folder in tops:
        for where, inside, files in os.walk(os.path.join(root, folder) if folder else root):
            inside[:] = sorted(d for d in inside if not d.startswith("."))
            for name in sorted(files):
                if not name.endswith((".yml", ".yaml")):
                    continue
                path = os.path.join(where, name)
                try:
                    with open(path, encoding="utf-8") as f:
                        for rule in yaml.safe_load_all(f):
                            if isinstance(rule, dict) and isinstance(rule.get("detection"), dict) and "condition" in rule["detection"]:
                                yield os.path.relpath(path, root), rule
                except (yaml.YAMLError, OSError, UnicodeDecodeError):
                    continue


def look(root):
    """[{"rule_id", "title", "level", "status", "file", "typed", "typed_same_program", "typed_elsewhere"}] for every rule with
    such a block, and how many rules were read."""
    found, read = [], 0
    for path, rule in rules(root):
        read += 1
        blocks = typed_blocks(rule["detection"])
        if any(blocks):
            found.append({"rule_id": str(rule.get("id") or ""), "title": str(rule.get("title") or ""), "level": str(rule.get("level") or ""),
                          "status": str(rule.get("status") or ""), "file": path.replace(os.sep, "/"),
                          **{column: " ".join(names) for column, names in zip(COLUMNS, blocks)}})
    return found, read


def new_since(found, known):
    """The blocks of the first column that an earlier list does not have: [(file, rule id, block)]."""
    seen = set()
    with open(known, encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            seen.update((row.get("rule_id", ""), block) for block in (row.get("typed") or "").split())
    return [(r["file"], r["rule_id"], block) for r in found for block in r["typed"].split() if (r["rule_id"], block) not in seen]


def main(argv=None):
    p = argparse.ArgumentParser(description="Sigma rules whose exception the attacker can type.")
    p.add_argument("root", help="a checkout of github.com/SigmaHQ/sigma, or any folder of Sigma rules")
    p.add_argument("--csv", default="", help="write the list here")
    p.add_argument("--known", default="", help="a list written earlier with --csv: what it has is accepted, and only what is new is named")
    p.add_argument("--fail", action="store_true", help="end with 1 where typing alone can satisfy a block (with --known: a new one)")
    o = p.parse_args(argv)
    if not os.path.isdir(o.root):
        print("No folder %s." % o.root)
        return 2
    found, read = look(o.root)
    if not read:
        print("No Sigma rule under %s." % o.root)
        return 2
    alone = [r for r in found if r["typed"]]
    by_level = {}
    for r in alone:
        by_level[r["level"]] = by_level.get(r["level"], 0) + 1
    same = [r for r in found if not r["typed"] and r["typed_same_program"]]
    print("%d rules read. %d have an exception that typing alone can satisfy." % (read, len(alone)))
    print("By level: " + ", ".join("%s %d" % (k or "none", v) for k, v in sorted(by_level.items(), key=lambda kv: -kv[1])))
    print("%d more have one that typing satisfies where the attack runs the program the exception names." % len(same))
    print("%d more have one that it satisfies only through the parent's command line or through words looked for anywhere in the event."
          % (len(found) - len(alone) - len(same)))
    if o.csv:
        with open(o.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["rule_id", "title", "level", "status", "file", *COLUMNS])
            w.writeheader()
            w.writerows(sorted(found, key=lambda r: r["file"]))
        print("The list is in %s." % o.csv)
    fresh = [(r["file"], r["rule_id"], block) for r in alone for block in r["typed"].split()]
    if o.known:
        fresh = new_since(found, o.known)
        print("%d of these blocks are not in %s%s" % (len(fresh), o.known, ":" if fresh else "."))
        for path, _, block in fresh:
            print("  %s  %s" % (path, block))
    return 1 if o.fail and fresh else 0


if __name__ == "__main__":
    sys.exit(main())
