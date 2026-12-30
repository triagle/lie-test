#!/usr/bin/env python3
"""What happens to a Sigma rule when the attacker types the rule's own exception? A measurement anybody can repeat.

    git clone --depth 1 https://github.com/SigmaHQ/sigma
    git clone --depth 1 https://github.com/redcanaryco/atomic-red-team
    pip install pysigma pyyaml
    python3 rules/drill.py sigma atomic-red-team --csv mine.csv

It reads the command lines of the test attacks in Atomic Red Team as text. It runs none of them and writes none of them out:
what it prints and saves are counts.

How a line is read. A shell is given the line, so a sensor reports up to three things, and a rule fires on the line when it
fires on any of them:
  the program the line starts   Image from the line's first word, CommandLine the line, the shell as its parent
  the shell                     cmd.exe /c, powershell.exe -Command or sh -c in front of the line
  the script block              for a PowerShell test: ScriptBlockText, the line
The rules are read by pySigma, so every modifier means what Sigma says it means. Only the last step is ours: holding a value
against a field.

What is tried. For every rule that typed_filters.py puts in its first column and that fires on a line, the text that makes
the rule's negated block true is added to the line in six places, and the rule is asked again. Counted is how often the rule
is then silent on everything the sensor reports, and how often no rule at all fires any more.

What this leaves out: parents above the shell, users, hashes and signers, which no test attack states; and whether the line
still does what the attacker wanted. Nothing was run.

Python 3.9 or newer, pySigma and PyYAML.
"""
import argparse
import csv
import glob
import os
import re
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import typed_filters as tf                                            # noqa: E402

PLACES = ("after", "twice", "in front", "inside", "glued", "glued in front")
SAID = {"after": "After the attack", "twice": "After it, twice", "in front": "Right after the program's name",
        "inside": "Before its last word, or inside its script", "glued": "Glued to its last word, no space",
        "glued in front": "Glued in front of its last word"}
MOST_TEXTS = 12                                                       # of one block: a list of "any of these" is typed one at a time
SHELLS = {"command_prompt": ("C:\\Windows\\System32\\cmd.exe", "Cmd.Exe", "cmd.exe /c "),
          "powershell": ("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "PowerShell.EXE", "powershell.exe -Command "),
          "sh": ("/bin/sh", "", "sh -c "), "bash": ("/bin/bash", "", "bash -c ")}
SYSTEMS = ("windows", "linux", "macos")
KINDS = ("process_creation", "ps_script")
_ARGUMENT = re.compile(r"#\{([^}]+)\}")
_COMMENT = {"command_prompt": re.compile(r"(?i)^(rem(\s|$)|::)"), "powershell": re.compile(r"^#"), "sh": re.compile(r"^#"), "bash": re.compile(r"^#")}


# ---- the test attacks, as text ------------------------------------------------------------------------------------

def attacks(root):
    """Every test with commands: {"id", "systems", "shell", "lines"}. An argument stands as its default."""
    out = []
    for path in sorted(glob.glob(os.path.join(root, "atomics", "T*", "T*.yaml"))):
        try:
            with open(path, encoding="utf-8") as f:
                sheet = yaml.safe_load(f)
        except (yaml.YAMLError, OSError, UnicodeDecodeError):
            continue
        for n, test in enumerate((sheet or {}).get("atomic_tests") or [], 1):
            executor = test.get("executor") or {}
            shell, command = executor.get("name"), executor.get("command")
            systems = [s for s in test.get("supported_platforms") or [] if s in SYSTEMS]
            if shell not in SHELLS or not isinstance(command, str) or not systems:
                continue
            if shell in ("command_prompt", "powershell"):
                systems = [s for s in systems if s == "windows"]
            else:
                systems = [s for s in systems if s != "windows"]
            defaults = {str(k): str((v or {}).get("default", "")) for k, v in (test.get("input_arguments") or {}).items()}
            for _ in range(2):                                        # a default may name another argument
                command = _ARGUMENT.sub(lambda m: defaults.get(m.group(1), m.group(0)), command)
            lines = []
            for line in command.splitlines():
                line = line.strip()
                if line and not _COMMENT[shell].match(line) and line not in lines:
                    lines.append(line)
            if lines and systems:
                out.append({"id": "%s-%d" % (sheet.get("attack_technique") or os.path.basename(path)[:-5], n), "systems": systems, "shell": shell, "lines": lines})
    return out


def first_word(line):
    """Where the first word of a line ends, and the word without its quotes."""
    text = line.lstrip()
    start = len(line) - len(text)
    if text[:1] in "\"'":
        end = text.find(text[0], 1)
        if end > 0:
            return start + end + 1, text[1:end]
    m = re.match(r"\S+", text)
    return (start + m.end(), m.group(0)) if m else (start, "")


def readings(line, system, shell):
    """What a sensor reports when a shell is given this line: [(kind, {field: value})]."""
    image, original, prefix = SHELLS[shell]
    word = first_word(line)[1]
    if system == "windows":
        name = word.replace("/", "\\").rsplit("\\", 1)[-1]
        if "." not in name:
            name, word = name + ".exe", word + ".exe"
        program = {"Image": word if "\\" in word else "C:\\Windows\\System32\\" + name, "OriginalFileName": name}
        whole = {"Image": image, "OriginalFileName": original}
    else:
        program = {"Image": word if word.startswith("/") else "/usr/bin/" + word.rsplit("/", 1)[-1]}
        whole = {"Image": image}
    whole["CommandLine"] = prefix + line
    program.update(CommandLine=line, ParentImage=image, ParentCommandLine=whole["CommandLine"])
    out = [("process_creation", program), ("process_creation", whole)]
    if shell == "powershell":
        out.append(("ps_script", {"ScriptBlockText": line}))
    return out


def typed(line, text):
    """One text in six places of a line: {place: the line with it, or None where the line has no such place}."""
    front = first_word(line)[0]
    body = line.rstrip()
    last = body.rfind(" ")
    return {"after": line + " " + text, "twice": line + " " + text + " " + text,
            "in front": line[:front] + " " + text + line[front:] if 0 < front < len(body) else None,
            "inside": line[:last] + " " + text + line[last:] if last > 0 else None,
            "glued": body + text.strip(),
            "glued in front": line[:last + 1] + text.strip() + line[last + 1:] if last > 0 else None}


# ---- the rules, read by pySigma -----------------------------------------------------------------------------------

def _pattern(parts, special):
    multi, single = special.WILDCARD_MULTI, special.WILDCARD_SINGLE
    out = []
    for p in parts:
        if isinstance(p, str):
            out.append(re.escape(p))
        elif p is multi:
            out.append(".*")
        elif p is single:
            out.append(".")
        else:
            return None                                               # a placeholder: nothing here can fill it
    return "".join(out)


def _holds(value, types):
    """A function that says whether a field's value (None where the event has no such field) is what this Sigma value asks."""
    if isinstance(value, types.SigmaNull):
        return lambda text: text is None
    if isinstance(value, types.SigmaExists):
        want = bool(value.exists)
        return lambda text: (text is not None) == want
    if isinstance(value, types.SigmaExpansion):
        any_of = [_holds(v, types) for v in value.values]
        return lambda text: any(f(text) for f in any_of)
    if isinstance(value, types.SigmaRegularExpression):
        flags = 0
        for flag in value.flags:
            flags |= {"IGNORECASE": re.I, "MULTILINE": re.M, "DOTALL": re.S}.get(flag.name, 0)
        try:
            rx = re.compile(str(value.regexp), flags)
        except re.error:
            return lambda text: False
        return lambda text: text is not None and rx.search(text) is not None
    if isinstance(value, types.SigmaString):
        cased, parts = isinstance(value, types.SigmaCasedString), list(value.s)
        multi = types.SpecialChars.WILDCARD_MULTI
        plain = [p if cased else p.lower() for p in parts if isinstance(p, str)]
        fold = (lambda t: t) if cased else str.lower
        if len(plain) == len(parts) <= 1:                             # no wildcard: the whole value, or the empty one
            want = plain[0] if plain else ""
            return lambda text: text is not None and fold(text) == want
        if len(plain) == 1 and all(p is multi for p in parts if not isinstance(p, str)):
            want = plain[0]
            if parts[0] is multi and parts[-1] is multi and len(parts) == 3:
                return lambda text: text is not None and want in fold(text)
            if parts[-1] is multi and len(parts) == 2:
                return lambda text: text is not None and fold(text).startswith(want)
            if parts[0] is multi and len(parts) == 2:
                return lambda text: text is not None and fold(text).endswith(want)
        pattern = _pattern(parts, types.SpecialChars)
        if pattern is None:
            return lambda text: False
        rx = re.compile(pattern, re.S | (0 if cased else re.I))
        return lambda text: text is not None and rx.fullmatch(text) is not None
    if isinstance(value, types.SigmaNumber):
        want = str(value.number)
        return lambda text: text is not None and text.strip() == want
    if isinstance(value, types.SigmaBool):
        want = str(value.boolean).lower()
        return lambda text: text is not None and text.strip().lower() == want
    return lambda text: False                                         # a network range, a comparison, another field: not in these events


def _word_holds(value, types):
    """The same for a bare word, which is looked for anywhere in the event."""
    if isinstance(value, types.SigmaString) and not isinstance(value, types.SigmaRegularExpression):
        multi = types.SpecialChars.WILDCARD_MULTI
        parts = list(value.s)
        if not parts or parts[0] is not multi:
            parts.insert(0, multi)
        if parts[-1] is not multi:
            parts.append(multi)
        pattern = _pattern(parts, types.SpecialChars)
        if pattern is None:
            return lambda text: False
        rx = re.compile(pattern, re.S | (0 if isinstance(value, types.SigmaCasedString) else re.I))
        return lambda text: rx.fullmatch(text) is not None
    inner = _holds(value, types)
    return lambda text: inner(text)


def _longest(value, types):
    """Text that has to be in the event for this value to hold, in small letters, or None where no such text can be named."""
    if isinstance(value, types.SigmaExpansion):
        found = [_longest(v, types) for v in value.values]
        return None if not found or any(f is None for f in found) else {x for f in found for x in f}
    if isinstance(value, types.SigmaString) and not isinstance(value, types.SigmaRegularExpression):
        plain = [p for p in value.s if isinstance(p, str) and p]
        return {max(plain, key=len).lower()} if plain else None
    return None


def compiled(node, conditions, types):
    """One parsed condition as (a function of an event, the texts one of which has to be in the event for it to be true or None)."""
    if isinstance(node, conditions.ConditionNOT):
        inner = compiled(node.args[0], conditions, types)[0]
        return (lambda event: not inner(event)), None
    if isinstance(node, (conditions.ConditionAND, conditions.ConditionOR)):
        made = [compiled(a, conditions, types) for a in node.args]
        tests, needs = [m[0] for m in made], [m[1] for m in made]
        if isinstance(node, conditions.ConditionAND):
            known = [n for n in needs if n is not None]
            return (lambda event: all(t(event) for t in tests)), (min(known, key=len) if known else None)
        return (lambda event: any(t(event) for t in tests)), (None if any(n is None for n in needs) else {x for n in needs for x in n})
    if isinstance(node, conditions.ConditionFieldEqualsValueExpression):
        field, holds = str(node.field).lower(), _holds(node.value, types)
        return (lambda event: holds(event.get(field))), _longest(node.value, types)
    if isinstance(node, conditions.ConditionValueExpression):
        holds = _word_holds(node.value, types)
        return (lambda event: holds(event["*"])), _longest(node.value, types)
    return (lambda event: False), None


def load(root):
    """The rules about a process or a PowerShell script, each ready to ask: [{"id", "title", "level", "file", "kind", "system", "test", "need",
    "blocks": {the blocks that silence it together: [texts]}}], and how many could not be read."""
    from sigma import conditions, types
    from sigma.rule import SigmaRule
    out, unread = [], 0
    for path, rule in tf.rules(root):
        source = rule.get("logsource") or {}
        kind, system = source.get("category"), source.get("product")
        if kind not in KINDS or system not in SYSTEMS:
            continue
        try:
            parsed = SigmaRule.from_dict(rule, collect_errors=True)
            if parsed.errors:
                raise ValueError(parsed.errors[0])
            made = [compiled(c.parsed, conditions, types) for c in parsed.detection.parsed_condition]
        except Exception:                                             # a rule pySigma will not read is a rule nobody runs as it is
            unread += 1
            continue
        tests, needs = [m[0] for m in made], [m[1] for m in made]
        blocks = exceptions(rule["detection"], types)
        out.append({"id": str(rule.get("id") or ""), "title": " ".join(str(rule.get("title") or "").split()), "level": str(rule.get("level") or ""),
                    "file": path.replace(os.sep, "/"), "kind": kind, "system": system, "blocks": blocks,
                    "test": (lambda event, tests=tests: any(t(event) for t in tests)),
                    "need": None if any(n is None for n in needs) else {x for n in needs for x in n}})
    return out, unread


def _texts(alternative, types):
    """The texts that make one alternative of a block true once they are in the line, each as (text, whether it has to end the
    line): a list of "any of these" gives one text each."""
    ways = [("", "")]                                                 # what may stand anywhere, and what has to stand last
    for key, value in alternative.items():
        how = [x.strip().lower() for x in str(key).split("|")[1:]]
        if "re" in how:
            return []                                                 # a pattern is not a text to type
        said = []
        for v in value if isinstance(value, list) else [value]:
            parts = types.SigmaString(str(v)).s
            said.append("".join(p if isinstance(p, str) else "_" if p is types.SpecialChars.WILDCARD_SINGLE else "" for p in parts))
        options = [" ".join(said)] if "all" in how else said
        last = "endswith" in how
        ways = [((a, o) if last else ((a + " " + o) if a else o, b)) for a, b in ways for o in options][:MOST_TEXTS]
    return [w for w in ways if "".join(w).strip()]


def exceptions(detection, types):
    """What can be typed to silence one detection: {"the blocks, by name": [texts]}. Blocks the condition negates together are
    typed together, and a text that has to end the line stands last."""
    names = [str(k) for k in detection if k != "condition"]

    def can(name):
        body = detection.get(name)
        return isinstance(body, (dict, list)) and any(tf._typed_only(a) for a in (body if isinstance(body, list) else [body]))

    def texts_of(name):
        body = detection[name]
        return [t for a in (body if isinstance(body, list) else [body]) if tf._typed_only(a) for t in _texts(a, types)]

    out, conditions = {}, detection.get("condition")
    for c in conditions if isinstance(conditions, list) else [conditions]:
        for blocks in tf.silencing_sets(tf.parse(c, names), can):
            ways = [("", "")]
            for name in sorted(blocks):                               # one block: every text of it. Several: one of each, twelve ways at most
                found = [(" ".join(x for x in (anywhere, text) if x), at_end or last) for anywhere, last in ways for text, at_end in texts_of(name)]
                ways = found if len(blocks) == 1 else found[:MOST_TEXTS]
            texts = [" ".join(x for x in w if x) for w in ways if "".join(w).strip()]
            kept = out.setdefault(" ".join(sorted(blocks)), [])
            kept += [t for t in texts if t not in kept]
    return {k: v for k, v in out.items() if v}


# ---- the measurement ----------------------------------------------------------------------------------------------

class Book:
    """The rules with an index: which of them can fire on an event at all."""

    def __init__(self, rules):
        self.rules, self.always, self.by_text = rules, {}, {}
        for n, r in enumerate(rules):
            key = (r["kind"], r["system"])
            if r["need"] is None:
                self.always.setdefault(key, []).append(n)
            else:
                for text in r["need"]:
                    self.by_text.setdefault(key, {}).setdefault(text, []).append(n)

    @staticmethod
    def event(fields):
        event = {k.lower(): v for k, v in fields.items()}
        event["*"] = " ".join(fields.values())
        return event

    def fired(self, seen, system, only=None):
        """The rules that fire on any of these readings, as their numbers. With `only`, just whether that one does."""
        hits = set()
        for kind, fields in seen:
            event = self.event(fields)
            if only is not None:
                r = self.rules[only]
                if r["kind"] == kind and r["system"] == system and r["test"](event):
                    return {only}
                continue
            low = event["*"].lower()
            ask = set(self.always.get((kind, system), ()))
            for text, who in self.by_text.get((kind, system), {}).items():
                if text in low:
                    ask.update(who)
            hits.update(n for n in ask - hits if self.rules[n]["test"](event))
        return hits


def measure(rules, tests, say=None):
    """Every listed rule that fires on a test line, with its own exception typed into the line in six places."""
    book = Book(rules)
    ways = {p: {"tries": 0, "silent": 0, "alone": 0} for p in PLACES}
    by_rule, lines, after = {}, 0, {}
    for done, test in enumerate(tests):
        if say and done % 200 == 0:
            say("%d of %d tests" % (done, len(tests)))
        for system in test["systems"]:
            for line in test["lines"]:
                lines += 1
                for n in sorted(book.fired(readings(line, system, test["shell"]), system)):
                    rule = rules[n]
                    if not rule["blocks"]:
                        continue
                    got = by_rule.setdefault(n, {"tests": set(), "tries": 0, "silent": 0, "alone": 0, "ways": {p: [0, 0] for p in PLACES}})
                    got["tests"].add(test["id"])
                    for text in dict.fromkeys(t for texts in rule["blocks"].values() for t in texts):                 # each text once
                        for place, changed in typed(line, text).items():
                            if changed is None:
                                continue
                            seen = readings(changed, system, test["shell"])
                            ways[place]["tries"] += 1
                            got["tries"] += 1
                            got["ways"][place][1] += 1
                            if book.fired(seen, system, only=n):
                                continue
                            ways[place]["silent"] += 1
                            got["silent"] += 1
                            got["ways"][place][0] += 1
                            key = (changed, system, test["shell"])
                            if key not in after:
                                after[key] = not book.fired(seen, system)
                            if after[key]:
                                ways[place]["alone"] += 1
                                got["alone"] += 1
    return {"ways": ways, "rules": by_rule, "lines": lines}


def table(got):
    rows = ["| Where the exception was typed | Tries | The rule stayed silent | And no rule at all fired |", "|---|---|---|---|"]
    for p in PLACES:
        w = got["ways"][p]
        rows.append("| %s | %s | %s | %s |" % (SAID[p], format(w["tries"], ","), format(w["silent"], ","), format(w["alone"], ",")))
    total = {k: sum(w[k] for w in got["ways"].values()) for k in ("tries", "silent", "alone")}
    rows.append("| All six | %s | %s | %s |" % tuple(format(total[k], ",") for k in ("tries", "silent", "alone")))
    return "\n".join(rows)


def main(argv=None):
    p = argparse.ArgumentParser(description="A Sigma rule's own exception, typed into the test attacks the rule catches.")
    p.add_argument("sigma", help="a checkout of github.com/SigmaHQ/sigma")
    p.add_argument("atomics", help="a checkout of github.com/redcanaryco/atomic-red-team")
    p.add_argument("--csv", default="", help="write the count for every rule here")
    o = p.parse_args(argv)
    if not any(os.path.isdir(os.path.join(o.sigma, f)) for f in tf.FOLDERS) or not os.path.isdir(os.path.join(o.atomics, "atomics")):
        print("Give the top of a checkout of SigmaHQ/sigma and of redcanaryco/atomic-red-team.")
        return 2
    try:
        rules, unread = load(o.sigma)
    except ImportError:
        print("This needs pySigma: pip install pysigma")
        return 2
    tests = attacks(o.atomics)
    listed = sum(1 for r in rules if r["blocks"])
    print("%d rules about a process or a PowerShell script read (%d could not be). %d of them have an exception typing alone can satisfy."
          % (len(rules), unread, listed))
    got = measure(rules, tests, say=lambda text: print("  " + text, file=sys.stderr))
    tried = {n: g for n, g in got["rules"].items() if g["tries"]}
    print("%d tests, %d lines. %d of the %d fire on at least one line." % (len(tests), got["lines"], len(tried), listed))
    print()
    print(table(got))
    print()
    silent = [g for g in tried.values() if g["silent"]]
    print("By rule: %d of %d fell silent at least once, %d of them every time. For %d there was a try after which no rule fired."
          % (len(silent), len(tried), sum(1 for g in silent if g["silent"] == g["tries"]), sum(1 for g in tried.values() if g["alone"])))
    if o.csv:
        with open(o.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["rule_id", "title", "level", "file", "blocks_typed", "tests_caught", "tries", "silent", "no_rule_fired",
                        *("silent_" + p.replace(" ", "_") for p in PLACES)])
            for n, g in sorted(tried.items(), key=lambda kv: (-kv[1]["silent"], rules[kv[0]]["title"])):
                r = rules[n]
                w.writerow([r["id"], r["title"], r["level"], r["file"], " ".join(r["blocks"]), len(g["tests"]), g["tries"], g["silent"], g["alone"],
                            *("%d/%d" % tuple(g["ways"][p]) for p in PLACES)])
        print("Every rule is in %s." % o.csv)
    return 0


if __name__ == "__main__":
    sys.exit(main())
