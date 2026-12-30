"""rules/typed_filters.py: how a condition is read, which blocks typing can satisfy, and the two lists in the folder."""
import csv
import os
import sys

import pytest

yaml = pytest.importorskip("yaml")
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "rules"))
import typed_filters as tf

NAMES = ["selection", "selection_a", "selection_b", "filter", "filter_main_x", "filter_main_y", "filter_optional_z", "exclude"]
CAN = {"filter", "filter_main_x", "filter_optional_z", "exclude"}          # the blocks typing can make true in these tests


@pytest.mark.parametrize("condition, want", [
    ("selection and not filter", {"filter"}),
    ("not filter and selection", {"filter"}),
    ("selection and not 1 of filter_*", {"filter_main_x", "filter_optional_z"}),
    ("all of selection_* and not 1 of filter_main_* and not 1 of filter_optional_*", {"filter_main_x", "filter_optional_z"}),
    ("selection and not (filter or exclude)", {"filter", "exclude"}),
    ("selection and not (filter and exclude)", {"filter", "exclude"}),
    ("selection and not (filter and filter_main_y)", None),                # both are needed, and one cannot be typed
    ("1 of selection_* and not all of filter_main_*", None),
    ("selection and not 1 of filter_main_*", {"filter_main_x"}),
    ("selection and not filter_main_y", None),
    ("selection and not not filter", None),
    ("selection or 1 of selection_*", None),
    ("(selection_a and not filter) or (selection_b and not filter_main_y)", {"filter"}),          # each side by itself
    ("selection and not (selection_a and not exclude)", None),             # typing makes a block true, never false
    ("selection and not filter | count() by User > 5", {"filter"}),
    ("selection and not 1 of them", CAN),
    ("selection and not 1 of nothing_*", None),
])
def test_what_silences_a_condition(condition, want):
    assert tf.silenced_by(tf.parse(condition, NAMES), lambda name: name in CAN) == want


@pytest.mark.parametrize("condition, want", [
    ("selection and not filter", [{"filter"}]),
    ("selection and not (filter or exclude)", [{"filter"}, {"exclude"}]),
    ("selection and not (filter and exclude)", [{"filter", "exclude"}]),
    ("selection and not all of filter_*", []),                             # filter_main_y cannot be typed, and all are needed
    ("selection and not (filter and 1 of filter_main_*)", [{"filter", "filter_main_x"}]),
    ("(selection_a and not filter) or (selection_b and not exclude)", [{"filter"}, {"exclude"}]),
    ("selection and not filter and not filter", [{"filter"}]),
    ("selection or selection_a", []),
])
def test_which_blocks_have_to_be_typed_together(condition, want):
    tree = tf.parse(condition, NAMES)
    got = tf.silencing_sets(tree, lambda name: name in CAN)
    assert got == [frozenset(w) for w in want]
    assert {name for one in got for name in one} == (tf.silenced_by(tree, lambda name: name in CAN) or set()), "the two never name different blocks"


def test_how_a_condition_is_read():
    assert tf.parse("a and not (b or 1 of f_*)", ["a", "b", "f_1", "f_2"]) == (
        "and", [("block", "a"), ("not", ("or", [("block", "b"), ("or", [("block", "f_1"), ("block", "f_2")])]))])
    assert tf.parse("a or b and c", ["a", "b", "c"]) == ("or", [("block", "a"), ("and", [("block", "b"), ("block", "c")])])
    assert tf.parse("all of them", ["a", "b"]) == ("and", [("block", "a"), ("block", "b")])


def test_what_typing_can_satisfy():
    typed = tf._typed_only
    assert typed({"CommandLine|contains": "x"}) and typed({"CommandLine|contains|all": ["a", "b"]}) and typed({"ScriptBlockText|contains": "x"})
    assert typed({"CommandLine|endswith": "x"}) and typed({"CommandLine|re": "abc"}) and typed({"CommandLine|contains|windash": "-x"})
    assert not typed({"CommandLine|startswith": "x"}) and not typed({"CommandLine": "x"}) and not typed({"CommandLine|re": "^abc$"})
    assert not typed({"ParentImage|endswith": "x"}) and not typed({"CommandLine|contains": "x", "ParentImage|endswith": "y"})
    assert not typed({"CommandLine": None}) and not typed({}) and not typed({"Image|endswith": "x"}, ("program",)), "a program alone is not typed"
    named = {"Image|endswith": "\\reg.exe", "CommandLine|contains": ["export", "save"]}
    assert not typed(named) and typed(named, ("program",))
    parent = {"ParentCommandLine|contains": "x"}
    assert not typed(parent) and not typed(parent, ("program",)) and typed(parent, ("parent",))
    assert not typed("a bare word") and typed("a bare word", ("words",))


def rule(detection, **more):
    return yaml.safe_dump({"title": "A rule", "id": "00000000-0000-0000-0000-000000000001", "level": "high", "status": "test",
                           "logsource": {"category": "process_creation", "product": "windows"}, "detection": detection, **more})


def test_a_folder_of_rules(tmp_path, capsys):
    folder = tmp_path / "rules" / "windows"
    folder.mkdir(parents=True)
    (folder / "typed.yml").write_text(rule({"selection": {"Image|endswith": "\\x.exe"}, "filter_main_a": {"CommandLine|contains": "C:\\Program Files\\"},
                                            "filter_main_b": {"ParentImage|endswith": "\\setup.exe"}, "condition": "selection and not 1 of filter_main_*"}))
    (folder / "named.yml").write_text(rule({"selection": {"Image|endswith": "\\reg.exe"}, "filter": {"Image|endswith": "\\reg.exe", "CommandLine|contains": "save"},
                                            "condition": "selection and not filter"}, id="00000000-0000-0000-0000-000000000002"))
    (folder / "held.yml").write_text(rule({"selection": {"CommandLine|contains": "x"}, "filter": {"ParentImage|endswith": "\\a.exe", "CommandLine|contains": "y"},
                                           "condition": "selection and not filter"}, id="00000000-0000-0000-0000-000000000003"))
    (folder / "none.yml").write_text(rule({"selection": {"CommandLine|contains": "x"}, "condition": "selection"}, id="00000000-0000-0000-0000-000000000004"))
    (folder / "words.yml").write_text(rule({"keywords": ["attack"], "filter": ["scanner"], "condition": "keywords and not filter"},
                                           id="00000000-0000-0000-0000-000000000005"))
    (folder / "parent.yml").write_text(rule({"selection": {"Image|endswith": "\\x.exe"}, "filter": {"ParentCommandLine|contains": "\\tools\\"},
                                             "condition": "selection and not filter"}, id="00000000-0000-0000-0000-000000000006"))
    (folder / "both.yml").write_text(rule({"selection": {"Image|endswith": "\\x.exe"}, "filter_a": {"CommandLine|contains": "a"},
                                           "filter_b": {"ParentImage|endswith": "\\b.exe"}, "condition": "selection and not (filter_a and filter_b)"},
                                          id="00000000-0000-0000-0000-000000000007"))
    (folder / "broken.yml").write_text("title: [unclosed")
    found, read = tf.look(str(tmp_path))
    assert read == 7 and {(r["file"], r["typed"], r["typed_same_program"], r["typed_elsewhere"]) for r in found} == {
        ("rules/windows/typed.yml", "filter_main_a", "", ""), ("rules/windows/named.yml", "", "filter", ""),
        ("rules/windows/words.yml", "", "", "filter"), ("rules/windows/parent.yml", "", "", "filter")}
    out = tmp_path / "list.csv"
    assert tf.main([str(tmp_path), "--csv", str(out)]) == 0
    said = capsys.readouterr().out
    assert "7 rules read. 1 have an exception that typing alone can satisfy." in said and "1 more have one that typing satisfies where" in said
    assert "2 more have one that it satisfies only through the parent" in said
    assert [r["file"].split("/")[-1] for r in csv.DictReader(out.open(encoding="utf-8"))] == ["named.yml", "parent.yml", "typed.yml", "words.yml"]
    assert tf.main([str(tmp_path / "nothing")]) == 2 and "No folder" in capsys.readouterr().out
    empty = tmp_path / "empty"
    empty.mkdir()
    assert tf.main([str(empty)]) == 2 and "No Sigma rule under" in capsys.readouterr().out


def test_a_team_runs_it_on_its_own_rules_in_a_build(tmp_path, capsys):
    """Any layout is read; what was accepted once stays accepted; a new block of that kind fails the build."""
    mine = tmp_path / "detections" / "endpoint"
    mine.mkdir(parents=True)
    (tmp_path / "detections" / ".git").mkdir()
    (tmp_path / "detections" / ".git" / "config.yml").write_text(rule({"selection": {"CommandLine|contains": "x"}, "filter": {"CommandLine|contains": "y"},
                                                                       "condition": "selection and not filter"}))
    (mine / "old.yaml").write_text(rule({"selection": {"Image|endswith": "\\x.exe"}, "filter_main_a": {"CommandLine|contains": "C:\\Program Files\\"},
                                         "condition": "selection and not 1 of filter_main_*"}))
    (mine / "fine.yml").write_text(rule({"selection": {"CommandLine|contains": "x"}, "condition": "selection"}, id="00000000-0000-0000-0000-000000000002"))
    (mine / "notes.yml").write_text("just: notes\n")
    root, accepted = str(tmp_path / "detections"), str(tmp_path / "accepted.csv")
    assert tf.main([root, "--fail"]) == 1 and "2 rules read. 1 have an exception" in capsys.readouterr().out, "a hidden folder is not read"
    assert tf.main([root, "--csv", accepted]) == 0 and tf.main([root, "--known", accepted, "--fail"]) == 0
    assert "0 of these blocks are not in" in capsys.readouterr().out
    (mine / "new.yml").write_text(rule({"selection": {"Image|endswith": "\\y.exe"}, "filter_optional_tool": {"CommandLine|contains": "\\tool\\"},
                                        "condition": "selection and not 1 of filter_optional_*"}, id="00000000-0000-0000-0000-000000000003"))
    (mine / "old.yaml").write_text(rule({"selection": {"Image|endswith": "\\x.exe"}, "filter_main_a": {"CommandLine|contains": "C:\\Program Files\\"},
                                         "filter_main_b": {"CommandLine|contains": "setup"}, "condition": "selection and not 1 of filter_main_*"}))
    assert tf.main([root, "--known", accepted, "--fail"]) == 1
    said = capsys.readouterr().out
    assert "2 of these blocks are not in" in said and "endpoint/new.yml  filter_optional_tool" in said and "endpoint/old.yaml  filter_main_b" in said
    assert "filter_main_a" not in said and tf.main([root, "--known", accepted]) == 0


def test_the_two_lists_in_the_folder_say_what_the_page_says():
    with open(os.path.join(HERE, "rules", "measured.csv"), encoding="utf-8") as f:
        measured = list(csv.DictReader(f))
    with open(os.path.join(HERE, "rules", "typed_filters.csv"), encoding="utf-8") as f:
        listed = list(csv.DictReader(f))
    tries, silent = [int(r["tries"]) for r in measured], [int(r["silent"]) for r in measured]
    assert (len(measured), sum(tries), sum(silent)) == (60, 11226, 5536)
    places = ("after", "twice", "in_front", "inside", "glued", "glued_in_front")
    by_place = [sum(int(r["silent_" + p].split("/")[0]) for r in measured) for p in places]
    assert by_place == [955, 979, 858, 982, 806, 956] and all(sum(int(r["silent_" + p].split("/")[1]) for r in measured) == 1871 for p in places)
    assert sum(1 for s in silent if s) == 46 and sum(1 for s, t in zip(silent, tries) if s >= 0.9 * t) == 18 and sum(1 for s, t in zip(silent, tries) if s == t) == 11
    assert max(zip(silent, tries)) == (3412, 5040) and measured[0]["title"].startswith("Potentially Suspicious Powershell Script Execution")
    alone, lower = [int(r["no_other_public_rule_fired"]) for r in measured], [int(r["only_lower_rated_rules_fired"]) for r in measured]
    assert (sum(alone), sum(lower), alone[0], sum(1 for a in alone if a)) == (1817, 104, 1061, 32)
    assert all(a + b <= s for a, b, s in zip(alone, lower, silent)), "only a try in which the rule was silent can be one of these"

    first = [r for r in listed if r["typed"]]
    second = [r for r in listed if not r["typed"] and r["typed_same_program"]]
    third = [r for r in listed if not r["typed"] and not r["typed_same_program"]]
    assert (len(first), len(second), len(third)) == (154, 18, 15) and all(r["typed_elsewhere"] for r in third)
    assert {level: sum(1 for r in first if r["level"] == level) for level in ("medium", "high", "low", "critical")} == {"medium": 81, "high": 61, "low": 8, "critical": 4}
    assert sum(1 for r in first if all(b.startswith("filter_optional") for b in r["typed"].split())) == 26
    where = {r["rule_id"]: 1 if r["typed"] else 2 if r["typed_same_program"] else 3 for r in listed}
    fell = [where.get(r["rule_id"], 0) for r, s in zip(measured, silent) if s]
    held = [where.get(r["rule_id"], 0) for r, s in zip(measured, silent) if not s]
    assert (fell.count(1), fell.count(2), fell.count(3), fell.count(0)) == (42, 3, 0, 1) and held.count(1) == 3
    assert not any("\\" in r["exception_blocks"] or "contains" in r["exception_blocks"].lower() for r in measured), "blocks are named, their text is not copied"
    assert all(r["exception_blocks"] and "null" not in r["exception_blocks"] and "empty" not in r["exception_blocks"] for r in measured), "only blocks with a text to type"
