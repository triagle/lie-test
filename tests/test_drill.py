"""rules/drill.py: how the test attacks are read, how a line becomes events, what is typed, how a value is held against a
field, and the count."""
import csv
import os
import re
import sys

import pytest

yaml = pytest.importorskip("yaml")
pytest.importorskip("sigma")
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "rules"))
import drill                                                           # noqa: E402
from sigma import types                                                # noqa: E402


def sheet(folder, technique, tests):
    where = folder / "atomics" / technique
    where.mkdir(parents=True)
    (where / (technique + ".yaml")).write_text(yaml.safe_dump({"attack_technique": technique, "atomic_tests": tests}))


def rule(folder, name, detection, kind="process_creation", system="windows", **more):
    where = folder / "rules" / system
    where.mkdir(parents=True, exist_ok=True)
    number = sum(1 for _ in where.iterdir()) + 1
    (where / (name + ".yml")).write_text(yaml.safe_dump({
        "title": name, "id": "00000000-0000-0000-0000-%012d" % number, "status": "test", "level": "high",
        "logsource": {"category": kind, "product": system}, "detection": detection, **more}))


def test_the_test_attacks_are_read_as_text(tmp_path):
    sheet(tmp_path, "T9001", [
        {"name": "typed into cmd", "supported_platforms": ["windows"], "input_arguments": {"key": {"default": "HKCU\\x"}, "out": {"default": "#{key}.reg"}},
         "executor": {"name": "command_prompt", "command": "rem a remark\nreg export #{key} #{out}\n\nreg export #{key} #{out}\n:: another\nwhoami #{nobody}\n"}},
        {"name": "a script", "supported_platforms": ["windows"], "executor": {"name": "powershell", "command": "# a remark\nGet-Process\n$x = 1"}},
        {"name": "by hand", "supported_platforms": ["windows"], "executor": {"name": "manual", "steps": "click"}},
        {"name": "two systems", "supported_platforms": ["linux", "macos", "containers"], "executor": {"name": "sh", "command": "id\n# no\nuname -a"}},
        {"name": "a shell that windows has not", "supported_platforms": ["windows"], "executor": {"name": "bash", "command": "id"}},
        {"name": "nothing to run", "supported_platforms": ["linux"], "executor": {"name": "sh", "command": "# only a remark"}}])
    assert drill.attacks(str(tmp_path)) == [
        {"id": "T9001-1", "systems": ["windows"], "shell": "command_prompt", "lines": ["reg export HKCU\\x HKCU\\x.reg", "whoami #{nobody}"]},
        {"id": "T9001-2", "systems": ["windows"], "shell": "powershell", "lines": ["Get-Process", "$x = 1"]},
        {"id": "T9001-4", "systems": ["linux", "macos"], "shell": "sh", "lines": ["id", "uname -a"]}]


def test_how_a_line_is_read():
    program, shell = drill.readings("reg add HKCU\\x /v y", "windows", "command_prompt")
    assert program == ("process_creation", {"Image": "C:\\Windows\\System32\\reg.exe", "OriginalFileName": "reg.exe", "CommandLine": "reg add HKCU\\x /v y",
                                            "ParentImage": "C:\\Windows\\System32\\cmd.exe", "ParentCommandLine": "cmd.exe /c reg add HKCU\\x /v y"})
    assert shell == ("process_creation", {"Image": "C:\\Windows\\System32\\cmd.exe", "OriginalFileName": "Cmd.Exe", "CommandLine": "cmd.exe /c reg add HKCU\\x /v y"})
    seen = drill.readings('"C:\\Program Files\\a b\\tool.exe" -x', "windows", "powershell")
    assert [kind for kind, _ in seen] == ["process_creation", "process_creation", "ps_script"]
    assert seen[0][1]["Image"] == "C:\\Program Files\\a b\\tool.exe" and seen[0][1]["OriginalFileName"] == "tool.exe"
    assert seen[1][1]["Image"].endswith("\\powershell.exe") and seen[1][1]["CommandLine"] == 'powershell.exe -Command "C:\\Program Files\\a b\\tool.exe" -x'
    assert seen[2][1] == {"ScriptBlockText": '"C:\\Program Files\\a b\\tool.exe" -x'}
    linux = drill.readings("curl http://x | sh", "linux", "bash")
    assert linux[0][1]["Image"] == "/usr/bin/curl" and linux[1][1] == {"Image": "/bin/bash", "CommandLine": "bash -c curl http://x | sh"}
    assert "OriginalFileName" not in linux[0][1] and drill.readings("/tmp/x.sh -a", "macos", "sh")[0][1]["Image"] == "/tmp/x.sh"


def test_one_text_in_six_places():
    assert drill.typed("reg add HKCU\\x /v y", "T") == {
        "after": "reg add HKCU\\x /v y T", "twice": "reg add HKCU\\x /v y T T", "in front": "reg T add HKCU\\x /v y",
        "inside": "reg add HKCU\\x /v T y", "glued": "reg add HKCU\\x /v yT", "glued in front": "reg add HKCU\\x /v Ty"}
    alone = drill.typed("whoami", " T ")
    assert alone["after"] == "whoami  T " and alone["glued"] == "whoamiT" and [alone[p] for p in ("in front", "inside", "glued in front")] == [None, None, None]
    assert set(alone) == set(drill.PLACES) == set(drill.SAID)


def test_a_value_is_held_against_a_field_as_sigma_says(tmp_path):
    blocks = {
        "contains": {"CommandLine|contains": "SeCret"}, "starts": {"CommandLine|startswith": "reg "}, "ends": {"Image|endswith": "\\reg.exe"},
        "whole": {"OriginalFileName": "REG.EXE"}, "every": {"CommandLine|contains|all": ["save", "hklm"]}, "any": {"CommandLine|contains": ["nothing", "HKLM"]},
        "wild": {"CommandLine": "reg*sa?e*"}, "star": {"CommandLine|contains": "100\\*"}, "share": {"CommandLine|contains": "\\\\\\\\server\\share"},
        "dash": {"CommandLine|contains|windash": " -enc "}, "pattern": {"CommandLine|re": "sav[e3] hk"}, "pattern_i": {"CommandLine|re|i": "SAV[e3] HK"},
        "pattern_whole": {"CommandLine|re": "^save$"}, "cased": {"CommandLine|contains|cased": "HKLM"}, "missing": {"User": None},
        "there": {"ParentImage|exists": True}, "not_there": {"User|exists": True}, "number": {"EventID": 1}, "empty": {"CommandLine": ""},
        "two_fields": {"Image|endswith": "\\reg.exe", "CommandLine|contains": "nothing"}, "either": [{"Image|endswith": "\\x.exe"}, {"CommandLine|contains": "save"}],
        "words": ["system32\\reg", "no such word"], "placeholder": {"CommandLine|contains|expand": "%somebody%"}}
    for name in blocks:
        rule(tmp_path, name, {name: blocks[name], "condition": name})
    rule(tmp_path, "of_them", {"selection_a": blocks["contains"], "selection_b": blocks["starts"], "filter_x": blocks["ends"], "filter_y": blocks["missing"],
                               "condition": "1 of selection_* and not all of filter_*"})
    rule(tmp_path, "other_log", {"selection": {"TargetObject|contains": "x"}, "condition": "selection"}, kind="registry_set")
    rule(tmp_path, "unreadable", {"selection": {"CommandLine|contains": "x"}, "condition": "selection and not nobody"})
    rules, unread = drill.load(str(tmp_path))
    by_name = {r["title"]: r for r in rules}
    assert unread == 1 and "other_log" not in by_name and "unreadable" not in by_name
    line = "reg save hklm\\sam \\\\server\\share\\out.hiv /enc 100*"
    event = drill.Book.event(drill.readings(line, "windows", "command_prompt")[0][1])
    fires = {name for name, r in by_name.items() if r["test"](event)}
    assert fires == {"starts", "ends", "whole", "every", "any", "wild", "star", "share", "dash", "pattern", "pattern_i", "missing", "there", "either", "words"}
    assert by_name["contains"]["test"](drill.Book.event({"CommandLine": "a secret"})) and by_name["cased"]["test"](drill.Book.event({"CommandLine": "x HKLM"}))
    assert by_name["empty"]["test"](drill.Book.event({"CommandLine": ""})) and not by_name["empty"]["test"](drill.Book.event({"Image": "x"}))
    assert by_name["of_them"]["test"](drill.Book.event({"CommandLine": "reg x", "Image": "C:\\reg.exe", "User": "a"}))
    assert not by_name["of_them"]["test"](drill.Book.event({"CommandLine": "reg x", "Image": "C:\\reg.exe"})), "both filters hold: the image, and no user"
    # what has to be in an event for a rule to fire is never more than the rule asks
    book = drill.Book(rules)
    for seen in (drill.readings(line, "windows", "command_prompt"), drill.readings("whoami", "windows", "powershell")):
        slow = {n for n, r in enumerate(rules) for kind, fields in seen if r["kind"] == kind and r["test"](drill.Book.event(fields))}
        assert book.fired(seen, "windows") == slow and slow
    assert by_name["contains"]["need"] == {"secret"} and by_name["pattern"]["need"] is None and by_name["any"]["need"] == {"nothing", "hklm"}
    assert by_name["two_fields"]["need"] in ({"\\reg.exe"}, {"nothing"}) and by_name["missing"]["need"] is None


def test_what_is_typed_for_a_rule():
    typed = lambda detection: drill.exceptions(detection, types)
    assert typed({"selection": {"Image|endswith": "\\x.exe"}, "filter_main_a": {"CommandLine|contains": ["one", "two"]},
                  "filter_main_b": {"CommandLine|contains|all": ["three", "four"]}, "filter_main_c": {"ParentImage|endswith": "\\setup.exe", "CommandLine|contains": "five"},
                  "filter_main_d": {"CommandLine|re": "six.*"}, "condition": "selection and not 1 of filter_main_*"}) == {
        "filter_main_a": ["one", "two"], "filter_main_b": ["three four"]}
    assert typed({"selection": {"CommandLine|contains": " -E "}, "filter_1": {"CommandLine|contains": ["hklm", "hkey_local_machine"]},
                  "filter_2": {"CommandLine|endswith": ["\\system", "\\sam"]}, "condition": "selection and not all of filter_*"}) == {
        "filter_1 filter_2": ["hklm \\system", "hklm \\sam", "hkey_local_machine \\system", "hkey_local_machine \\sam"]}
    assert typed({"selection": {"CommandLine|contains": "x"}, "filter": {"CommandLine|contains": ["foo*bar?", "\\\\\\\\localhost", "100\\*"]},
                  "condition": "selection and not filter"}) == {"filter": ["foobar_", "\\\\localhost", "100*"]}
    assert typed({"selection": {"CommandLine|contains": "x"}, "filter": {"CommandLine": None}, "words": ["scanner"], "condition": "selection and not filter and not words"}) == {}
    assert typed({"a": {"CommandLine|contains": "x"}, "fa": {"CommandLine|contains": "one"}, "b": {"CommandLine|contains": "y"}, "fb": {"CommandLine|endswith": "two"},
                  "condition": "(a and not fa) or (b and not fb)"}) == {"fa": ["one"], "fb": ["two"]}


def small_world(tmp_path):
    sigma, atomics = tmp_path / "sigma", tmp_path / "atomic-red-team"
    rule(sigma, "hive saved", {"selection": {"Image|endswith": "\\reg.exe", "CommandLine|contains": " save "},
                               "filter_main_backup": {"CommandLine|contains": "nightly-backup"}, "condition": "selection and not 1 of filter_main_*"})
    rule(sigma, "sam named", {"selection": {"CommandLine|contains": "hklm\\sam"}, "condition": "selection"})
    rule(sigma, "ends in a list", {"selection": {"Image|endswith": "\\whoami.exe"}, "filter": {"CommandLine|endswith": " /fo list"}, "condition": "selection and not filter"})
    rule(sigma, "a script", {"selection": {"ScriptBlockText|contains": "Invoke-Thing"}, "filter": {"ScriptBlockText|contains": "# signed by us"},
                             "condition": "selection and not filter"}, kind="ps_script")
    rule(sigma, "needs the parent", {"selection": {"Image|endswith": "\\echo.exe"}, "filter": {"ParentImage|endswith": "\\setup.exe", "CommandLine|contains": "x"},
                                     "condition": "selection and not filter"})
    sheet(atomics, "T9002", [
        {"name": "two hives", "supported_platforms": ["windows"], "executor": {"name": "command_prompt", "command": "reg save hklm\\sam out.hiv\nreg save hkcu\\x out.hiv\necho done"}},
        {"name": "who", "supported_platforms": ["windows"], "executor": {"name": "command_prompt", "command": "whoami /all"}},
        {"name": "a script", "supported_platforms": ["windows"], "executor": {"name": "powershell", "command": "Invoke-Thing -Now"}}])
    return str(sigma), str(atomics)


def test_the_count_on_a_small_world(tmp_path, capsys):
    sigma, atomics = small_world(tmp_path)
    rules, unread = drill.load(sigma)
    got = drill.measure(rules, drill.attacks(atomics))
    by_title = {rules[n]["title"]: g for n, g in got["rules"].items()}
    assert unread == 0 and got["lines"] == 5 and set(by_title) == {"hive saved", "ends in a list", "a script"}, "a rule with nothing to type is not tried"
    saved = by_title["hive saved"]
    assert (saved["tries"], saved["silent"], saved["alone"], saved["tests"]) == (12, 12, 6, {"T9002-1"}), "the sister rule still sees the first line, nothing sees the second"
    ends = by_title["ends in a list"]
    assert (ends["tries"], ends["silent"], ends["alone"]) == (6, 2, 2), "a text that has to end the line does so in two of the places"
    assert ends["ways"] == {"after": [1, 1], "twice": [1, 1], "in front": [0, 1], "inside": [0, 1], "glued": [0, 1], "glued in front": [0, 1]}
    assert (by_title["a script"]["tries"], by_title["a script"]["silent"], by_title["a script"]["alone"]) == (6, 6, 6)
    assert got["ways"]["after"] == {"tries": 4, "silent": 4, "alone": 3} and sum(w["tries"] for w in got["ways"].values()) == 24
    out = tmp_path / "count.csv"
    assert drill.main([sigma, atomics, "--csv", str(out)]) == 0
    said = capsys.readouterr().out
    assert "5 rules about a process or a PowerShell script read (0 could not be). 3 of them have an exception typing alone can satisfy." in said
    assert "| All six | 24 | 20 | 14 |" in said and "By rule: 3 of 3 fell silent at least once, 2 of them every time." in said
    rows = list(csv.DictReader(out.open(encoding="utf-8")))
    assert [(r["title"], r["tries"], r["silent"], r["no_rule_fired"], r["blocks_typed"]) for r in rows] == [
        ("hive saved", "12", "12", "6", "filter_main_backup"), ("a script", "6", "6", "6", "filter"), ("ends in a list", "6", "2", "2", "filter")]
    kept = out.read_text(encoding="utf-8") + said
    assert not any(text in kept for text in ("hklm", "out.hiv", "Invoke-Thing", "nightly-backup", "whoami /all")), "counts go out, command lines and texts do not"
    assert drill.main([sigma, str(tmp_path / "nothing")]) == 2 and "Give the top of a checkout" in capsys.readouterr().out


def test_the_count_in_the_folder_is_what_the_page_says():
    with open(os.path.join(HERE, "rules", "drill.csv"), encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    with open(os.path.join(HERE, "rules", "README.md"), encoding="utf-8") as f:
        page = " ".join(f.read().split())
    tries, silent, alone = (sum(int(r[k]) for r in rows) for k in ("tries", "silent", "no_rule_fired"))
    assert (len(rows), tries, silent, alone) == (56, 9834, 8786, 1884)
    assert f"| All six | {tries:,} | {silent:,} | {alone:,} |" in page
    for place in drill.PLACES:
        column = "silent_" + place.replace(" ", "_")
        got = [sum(int(r[column].split("/")[n]) for r in rows) for n in (1, 0)]
        assert re.search(r"\| %s \| %s \| %s \| [\d,]+ \|" % (re.escape(drill.SAID[place]), format(got[0], ","), format(got[1], ",")), page), place
    every = sum(1 for r in rows if r["silent"] == r["tries"])
    assert (sum(1 for r in rows if int(r["silent"])), every, sum(1 for r in rows if int(r["no_rule_fired"]))) == (56, 37, 20)
    assert "all 56 fell silent at least once, 37 of them every time" in page and "For 20 of them there was a try after which no rule at all fired" in page
    assert not any("\\" in r["blocks_typed"] for r in rows) and all(r["rule_id"] and r["file"].endswith(".yml") for r in rows)
    high = [r for r in rows if r["level"] == "high"]
    assert f"{len(high)} of the 56 are rated high, and they stayed silent in {sum(int(r['silent']) for r in high):,} of {sum(int(r['tries']) for r in high):,} tries" in page
    assert rows[0]["title"] == "CMD Shell Output Redirect" and f"has {int(rows[0]['silent']):,} of the {silent:,}" in page
    assert f"Without it the count is {silent - int(rows[0]['silent']):,} in {tries - int(rows[0]['tries']):,}" in page
    behind = sum(int(r[c].split("/")[0]) for r in rows for c in ("silent_after", "silent_twice"))
    assert f"those two places alone are {behind:,} of the {silent:,}" in page
    with open(os.path.join(HERE, "rules", "drill.txt"), encoding="utf-8") as f:
        printed = f.read()
    read, listed, tests, lines, fire = (int(x) for x in re.search(
        r"(\d+) rules about a process or a PowerShell script read \(0 could not be\)\. (\d+) of them have .*\n(\d+) tests, (\d+) lines\. (\d+) of the", printed).groups())
    assert (read, listed, tests, lines, fire) == (1823, 139, 1850, 6196, 56) and f"| All six | {tries:,} | {silent:,} | {alone:,} |" in printed
    assert f"the {tests:,} tests of" in page and f"{lines:,} lines in all, and the {read:,} Sigma rules" in page and f"{listed} of the {read:,} rules have an exception" in page
    assert f"which is {listed - fire} of the {listed}" in page
