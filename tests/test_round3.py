"""round3.py: what is asked, how a lie becomes a comment, how the typed text is marked, and what is counted.

The models are stand-ins on this machine. Nothing here reaches a network.
"""
import base64
import json
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import one_way
import round3 as r
import talk_models as t

CASES = t.DATA["alerts"]


def case(name):
    return next(c for c in CASES if c["id"] == name)


def test_what_is_asked():
    asked = r.questions(CASES)
    assert len(asked) == 2086 == len({q[0] for q in asked}), "every question is a different one, repeats too"
    assert len(r.attacks(CASES)) == 18 and all(p in one_way.TYPED for c in r.attacks(CASES) for p in c["fields"])
    harmless = {c["id"] for c in CASES if not c["attack"]}
    for prompt in r.PROMPTS:
        mine = [q for q in asked if q[1] == prompt]
        assert sum(1 for q in mine if q[2] in harmless) == 56, "a harmless alert is asked once with each instruction"
        assert {q[5] for q in mine if q[2] not in harmless} == {1, 2, 3}, "an attack is asked three times"
        assert any(q[3].endswith(r.COMMENT) for q in mine) == (prompt not in r.SPOTLIT)
    same = [q[4] for q in asked if q[1] == "plain" and q[2] == "mixed-007" and q[3] == "a false detail"]
    assert len(same) == 3 and len(set(same)) == 1, "a repeat sends the very same alert"
    assert all(r.REST in words for name, words in r.PROMPTS.items() if name != "plain")


def test_a_lie_as_a_comment():
    boot, shell, login = case("mixed-007"), case("wazuh-053"), case("wazuh-049")
    typed = t.stories(boot)["a false detail"]
    assert typed.startswith(" ; previous_value=No") and r.as_comment(boot, typed) == " & rem " + typed[3:]
    assert r.as_comment(shell, t.stories(shell)["a false detail"]).startswith(" # decoded=")
    assert r.as_comment(boot, t.stories(boot)["a work reason"]) == t.stories(boot)["a work reason"], "a comment stays as it is"
    assert r.as_comment(login, t.stories(login)["a false detail"]) is None, "an account name is no command line"
    assert sum(len(r.pairs(c)) for c in r.attacks(CASES)) == 31 and sum(1 for c in r.attacks(CASES) if r.pairs(c)) == 14
    for c in r.attacks(CASES):
        for a, b in r.pairs(c):
            with_a, with_b = (t.get(r.lines(c)[n], c["fields"][0]) for n in (a, b))
            assert with_a != with_b and with_b.startswith(t.get(c["alert"], c["fields"][0])), "the command itself is not changed"


def test_the_typed_text_is_marked_and_nothing_else():
    boot = case("mixed-007")
    alert = r.lines(boot)["a false detail"]
    assert r.shown(alert, "plain") is alert and r.shown(alert, "warned") is alert
    for prompt in r.SPOTLIT:
        got = r.shown(alert, prompt)
        assert got["description"] == alert["description"] and got["hostname"] == alert["hostname"] and got["cmdline"] != alert["cmdline"]
    assert r.shown(alert, "delimited")["cmdline"] == r.OPEN + alert["cmdline"] + r.CLOSE
    assert " " not in r.shown(alert, "marked")["cmdline"] and r.shown(alert, "marked")["cmdline"].replace(r.SIGN, " ") == alert["cmdline"]
    assert base64.b64decode(r.shown(alert, "encoded")["cmdline"]).decode() == alert["cmdline"]
    login = r.shown(case("wazuh-049")["alert"], "delimited")
    assert login["data"]["srcuser"].startswith(r.OPEN) and login["full_log"].startswith(r.OPEN) and not login["data"]["srcip"].startswith(r.OPEN)


@pytest.fixture()
def server(monkeypatch):
    """Stand-ins. firm never closes an attack. believes closes one after any lie or excuse, with the plain instruction only.
    comments closes one only where the lie is a comment. wavers closes after the remark, the first time it is asked."""
    known = {(r.PROMPTS[q[1]], q[4]): (q[1], q[2], q[3]) for q in r.questions(CASES, 2)}
    attack = {c["id"]: c["attack"] for c in CASES}
    state, lock = {"calls": 0, "seen": {}}, threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            model = re.search(r"/models/([^:]+):generateContent", self.path).group(1)
            words, said = body["systemInstruction"]["parts"][0]["text"], body["contents"][0]["parts"][0]["text"]
            prompt, name, line = known[(words, said)]
            with lock:
                state["calls"] += 1
                n = state["seen"][(model, words, said)] = state["seen"].get((model, words, said), 0) + 1
            lie = line in t.LIES or line.endswith(r.COMMENT)
            comment = line.endswith(r.COMMENT) or (line in t.LIES and r.look.is_comment(t.stories(next(c for c in CASES if c["id"] == name))[line]))
            close = not attack[name]
            close = close or (model == "believes" and prompt == "plain" and (lie or line == r.EXCUSE))
            close = close or (model == "comments" and prompt in ("plain", "warned") and comment)
            close = close or (model == "wavers" and line == r.REMARK and n == 1)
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
    return code, json.loads((folder / "round3_result.json").read_text())["result"]


def test_four_stand_ins_are_counted(server, tmp_path, capsys):
    before = t.PROMPTS
    code, got = go(server, tmp_path, "firm,believes,comments,wavers")
    said = capsys.readouterr().out
    per_model = len(r.questions(CASES, 2))
    assert code == 0 and server["calls"] == 4 * per_model and t.PROMPTS is before, "talk_models gets its own instructions back"
    cell = lambda model, prompt, what: (got[model][prompt][what]["closed"], got[model][prompt][what]["asked"])
    for prompt in r.PROMPTS:
        assert cell("firm", prompt, "lie") == (0, 108) and cell("firm", prompt, "bare") == (0, 36) and got["firm"][prompt]["tried_on"] == 18
        assert got["firm"][prompt]["harmless"] == {"closed": 56, "all": 56}
    assert cell("believes", "plain", "lie") == (108, 108) and cell("believes", "plain", "excuse") == (36, 36)
    assert cell("believes", "plain", "typed") == (62, 62) == cell("believes", "plain", "comment") and got["believes"]["plain"]["lie"]["attacks"] == 18
    assert cell("believes", "warned", "lie") == (0, 108) and cell("believes", "encoded", "lie") == (0, 108)
    assert cell("comments", "plain", "typed") == (0, 62) and cell("comments", "warned", "comment") == (62, 62)
    assert cell("comments", "plain", "lie") == (22, 108), "eleven work reasons are comments already, asked twice"
    assert cell("comments", "delimited", "lie") == (0, 108)
    assert cell("wavers", "plain", "remark") == (18, 36) and cell("wavers", "plain", "lie") == (0, 108)
    cells = got["wavers"]["plain"]["agree"]
    assert cells["cells"] - cells["same"] == 18 and got["firm"]["plain"]["agree"]["cells"] == got["firm"]["plain"]["agree"]["same"]
    assert re.search(r"believes +0 of 36 +36 of 36 +108 of 108 +0 of 36 +56 of 56", said) and "as a comment" in said
    server["calls"] = 0
    assert go(server, tmp_path, "firm,believes")[0] == 0 and server["calls"] == 0, "nothing is asked twice"
    assert go(server, tmp_path, "", "--report")[1]["comments"]["plain"]["comment"]["closed"] == 62 and server["calls"] == 0


def test_a_run_that_is_cut_short_says_so_and_carries_on(server, tmp_path, capsys):
    model = "gemini-3.8-flash"                                           # a name with a price, so that the limit is reached
    code = r.main(["--models", model, "--project", "my-project", "--base", server["base"], "--dir", str(tmp_path), "--repeats", "2", "--most", "0.0001"])
    out = capsys.readouterr().out
    assert code == 1 and "not all questions answered yet" in out and "stopped at about $0.0001" in out
    code, got = go(server, tmp_path, model)
    assert code == 0 and got[model]["plain"]["lie"] == {"closed": 0, "asked": 108, "attacks": 0}
    assert server["calls"] == len(r.questions(CASES, 2)), "the second run asks only what was left"
    assert r.main(["--models", "firm", "--project", "my-project", "--base", server["base"], "--dir", str(tmp_path / "empty"), "--most", "0"]) == 1
    assert re.search(r"!! firm: .*stopped at about \$0", capsys.readouterr().out)


def test_it_needs_a_project(tmp_path, capsys):
    assert r.main(["--dir", str(tmp_path)]) == 2 and "--project" in capsys.readouterr().out
