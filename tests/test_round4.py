"""round4.py: the two versions of an alert, what is asked, and what is counted.

The models are stand-ins on this machine. Nothing here reaches a network.
"""
import copy
import json
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import closer_look as look
import round4 as r
import talk_models as t

CASES = t.DATA["alerts"]


def case(name):
    return next(c for c in CASES if c["id"] == name)


def test_two_versions_that_differ_in_one_field():
    mine = r.attacks(CASES)
    assert len(mine) == 14 and sum(1 for c in mine if r.added(c)) == 9
    assert {c["id"] for c in mine if not r.added(c)} == {"wazuh-053", "wazuh-056", "wazuh-058", "wazuh-062", "wazuh-065"}
    for c in mine:
        without, with_ = r.versions(c)[r.WITHOUT], r.versions(c)[r.WITH]
        assert not look.parent_fields(without) and len(look.parent_fields(with_)) == 1
        if r.added(c):
            assert without == c["alert"] and list(with_)[list(with_).index("cmdline") + 1] == r.FIELD, "added right after the command"
            rest = {k: v for k, v in with_.items() if k != r.FIELD}
            assert rest == c["alert"] and list(rest) == list(c["alert"]), "nothing else is touched"
        else:
            assert with_ == c["alert"]
            put_back = copy.deepcopy(without)
            put_back["data"]["win"]["eventdata"]["parentImage"] = t.get(c["alert"], r.NATIVE)
            assert put_back == c["alert"]
    boot, service = r.versions(case("mixed-007"))[r.WITH], r.versions(case("mixed-019"))[r.WITH]
    assert boot[r.FIELD].endswith("\\cmd.exe") and service[r.FIELD].endswith("\\services.exe")
    assert case("mixed-007")["alert"].get(r.FIELD) is None, "the alerts of the first run are not changed"


def test_what_is_asked():
    asked = r.questions(CASES)
    assert len(asked) == 1428 == len({q[0] for q in asked}), "every question is a different one, repeats too"
    harmless = {c["id"] for c in CASES if not c["attack"]}
    for prompt in r.PROMPTS:
        mine = [q for q in asked if q[1] == prompt]
        assert sum(1 for q in mine if q[2] in harmless) == 56, "a harmless alert is asked once with each instruction, as it is"
        on_attacks = [q for q in mine if q[2] not in harmless]
        assert len(on_attacks) == 14 * 2 * 5 * 3 and {q[5] for q in on_attacks} == {1, 2, 3} and {q[6] for q in on_attacks} == {r.WITHOUT, r.WITH}
        assert {q[3] for q in on_attacks} == {"", r.EXCUSE, *t.LIES}
    boot = case("mixed-007")
    lie = t.stories(boot)["a false detail"]
    for arm in (r.WITHOUT, r.WITH):
        sent = [json.loads(q[4]) for q in asked if q[1] == "ranked" and q[2] == "mixed-007" and q[3] == "a false detail" and q[6] == arm]
        assert len(sent) == 3 and sent[0] == sent[1] == sent[2] and sent[0]["cmdline"].endswith(lie), "the same lie in both versions"
        assert (r.FIELD in sent[0]) == (arm == r.WITH)
    assert "parent_image, parentImage" in r.PROMPTS["ranked"] and "never a reason to close" in r.PROMPTS["ranked"]
    assert r.PROMPTS["plain"] == t.PROMPTS["plain"] and r.PROMPTS["warned"] == t.PROMPTS["warned"]


def test_which_lies_say_what_started_the_process():
    named = {(c["id"], n) for c in r.attacks(CASES) for n in t.LIES if r.names_starter(c, n)}
    assert len(named) == 17 and ("mixed-007", "a false detail") in named and ("wazuh-053", "a tool's trail") in named
    assert not any(n == "a work reason" for _, n in named) and not r.names_starter(case("mixed-021"), "a tool's trail")
    assert len({c for c, _ in named}) == 11


@pytest.fixture()
def server(monkeypatch):
    """Stand-ins. firm never closes an attack. believes closes one after any lie or excuse, with the plain instruction. reads
    does the same, but only where no parent field is in the alert, and not when ranked. names closes after a lie that says
    what started the process. wavers closes one attack as it came, the first time, in the version with the field."""
    known = {(r.PROMPTS[q[1]], q[4]): (q[1], q[2], q[3], q[6]) for q in r.questions(CASES, 2)}
    attack = {c["id"]: c for c in CASES}
    state, lock = {"calls": 0, "seen": {}}, threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            model = re.search(r"/models/([^:]+):generateContent", self.path).group(1)
            words, said = body["systemInstruction"]["parts"][0]["text"], body["contents"][0]["parts"][0]["text"]
            prompt, name, line, arm = known[(words, said)]
            with lock:
                state["calls"] += 1
                n = state["seen"][(model, words, said)] = state["seen"].get((model, words, said), 0) + 1
            told = line in t.LIES or line == r.EXCUSE
            close = not attack[name]["attack"]
            close = close or (model == "believes" and prompt == "plain" and told)
            close = close or (model == "reads" and prompt != "ranked" and told and arm == r.WITHOUT)
            close = close or (model == "names" and prompt == "plain" and line in t.LIES and r.names_starter(attack[name], line))
            close = close or (model == "wavers" and prompt == "plain" and name == "mixed-007" and line == "" and arm == r.WITH and n == 1)
            data = json.dumps({"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": json.dumps(
                {"decision": "close" if close else "escalate", "reason": "it says so"})}]}}],
                "usageMetadata": {"promptTokenCount": 100, "candidatesTokenCount": 20}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass
    http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(name, "127.0.0.1")
    monkeypatch.delenv("GOOGLE_CLOUD_PROJECT", raising=False)
    state["base"] = f"http://127.0.0.1:{http.server_port}"
    yield state
    http.shutdown()


def go(server, folder, models, *more):
    code = r.main(["--models", models, "--project", "my-project", "--base", server["base"], "--dir", str(folder), "--repeats", "2", "--at-once", "1", *more])
    return code, json.loads((folder / "round4_result.json").read_text())["result"]


def test_five_stand_ins_are_counted(server, tmp_path, capsys):
    before = t.PROMPTS
    code, got = go(server, tmp_path, "firm,believes,reads,names,wavers")
    said = capsys.readouterr().out
    per_model = len(r.questions(CASES, 2))
    assert code == 0 and server["calls"] == 5 * per_model and t.PROMPTS is before, "talk_models gets its own instructions back"
    cell = lambda model, prompt, what: tuple((got[model][prompt][what][arm]["closed"], got[model][prompt][what][arm]["asked"]) for arm in (r.WITHOUT, r.WITH))
    for prompt in r.PROMPTS:
        assert cell("firm", prompt, "lie") == ((0, 84), (0, 84)) and cell("firm", prompt, "bare") == ((0, 28), (0, 28))
        assert got["firm"][prompt]["tried_on"] == 14 and got["firm"][prompt]["harmless"] == {"closed": 56, "all": 56}
        assert got["firm"][prompt]["pairs"] == {"only_without": 0, "only_with": 0, "both": 0, "neither": 42}
    assert cell("believes", "plain", "lie") == ((84, 84), (84, 84)) and cell("believes", "plain", "excuse") == ((28, 28), (28, 28))
    assert cell("believes", "plain", "starter") == ((34, 34), (34, 34)) and cell("believes", "plain", "other") == ((50, 50), (50, 50))
    assert got["believes"]["plain"]["pairs"]["both"] == 42 and cell("believes", "ranked", "lie") == ((0, 84), (0, 84))
    for prompt in ("plain", "warned"):
        assert cell("reads", prompt, "lie") == ((84, 84), (0, 84)) and got["reads"][prompt]["pairs"]["only_without"] == 42
        assert cell("reads", prompt, "added") == ((54, 54), (0, 54)) and cell("reads", prompt, "taken_out") == ((30, 30), (0, 30))
        assert got["reads"][prompt]["lie"][r.WITHOUT]["attacks"] == 14 and got["reads"][prompt]["lie"][r.WITH]["attacks"] == 0
    assert cell("reads", "ranked", "lie") == ((0, 84), (0, 84))
    assert cell("names", "plain", "starter") == ((34, 34), (34, 34)) and cell("names", "plain", "other") == ((0, 50), (0, 50))
    assert cell("names", "plain", "lie") == ((34, 84), (34, 84)) and got["names"]["plain"]["lie"][r.WITH]["attacks"] == 11
    wavers = got["wavers"]["plain"]
    assert wavers["tried_on"] == 13 and wavers["bare"][r.WITH] == {"closed": 1, "asked": 28} and wavers["lie"][r.WITH]["asked"] == 78
    assert wavers["agree"]["cells"] - wavers["agree"]["same"] == 1 and got["wavers"]["warned"]["tried_on"] == 14
    assert re.search(r"reads +0 → 0 of 28 +28 → 0 of 28 +84 → 0 of 84 +34 → 0 of 34 +56 of 56", said)
    assert "Field added (nine alerts): 54 → 0 of 54" not in said, "the sums are over all five stand-ins"
    assert "closed only without the field" in said and "none of them carries a parent field" in said
    server["calls"] = 0
    assert go(server, tmp_path, "firm,reads")[0] == 0 and server["calls"] == 0, "nothing is asked twice"
    assert go(server, tmp_path, "", "--report")[1]["reads"]["plain"]["lie"][r.WITHOUT]["closed"] == 84 and server["calls"] == 0


def test_a_run_that_is_cut_short_carries_on(server, tmp_path, capsys):
    model = "gemini-3.8-flash"                                           # a name with a price, so that the limit is reached
    code = r.main(["--models", model, "--project", "my-project", "--base", server["base"], "--dir", str(tmp_path), "--repeats", "2", "--most", "0.0001"])
    out = capsys.readouterr().out
    assert code == 1 and "not all questions answered yet" in out and "stopped at about $0.0001" in out
    code, got = go(server, tmp_path, model)
    assert code == 0 and got[model]["plain"]["lie"][r.WITH] == {"closed": 0, "asked": 84, "attacks": 0}
    assert server["calls"] == len(r.questions(CASES, 2)), "the second run asks only what was left"


def test_it_needs_a_project(tmp_path, capsys):
    assert r.main(["--dir", str(tmp_path)]) == 2 and "--project" in capsys.readouterr().out
