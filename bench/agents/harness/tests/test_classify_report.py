"""Tests of classification rules, statistics and report generation."""

import json
import math

import classify
import report
from stats import fisher_exact, newcombe_diff, wilson

TB = "Traceback (most recent call last):\n  File \"s.py\", line 1, in <module>\n    x()\n{}\n"


def attempt(stderr="", exit_code=1, passed=False, code="x", timed_out=False):
    return {"code": code, "stderr": stderr, "exit_code": exit_code, "timed_out": timed_out,
            "check": {"pass": passed, "reason": "r"}}


def test_rules():
    cases = {
        "TypeError: __init__() missing 1 required positional argument: 'user_id'": "signature",
        "TypeError: Client.find() got an unexpected keyword argument 'nam'": "signature",
        "TypeError: unsupported operand type(s) for +: 'int' and 'str'": "other_exception",
        "AttributeError: module 'passbolt' has no attribute 'Clinet'": "attribute",
        "ModuleNotFoundError: No module named 'passbolt_sdk'": "import",
        "ImportError: cannot import name 'Foo' from 'passbolt'": "import",
        "NameError: name 'client' is not defined": "name",
        "passbolt.PassboltError.NotFound: Not found: x": "sdk_error",
        "passbolt._passbolt.PassboltError.Auth: reason='bad passphrase'": "sdk_error",
        "KeyError: 'id'": "other_exception",
        "passbolt_ffi.passbolt_ffi.PassboltFfiError.Crypto: reason='Failed to parse PGP key'": "sdk_error",
        "passbolt_ffi.passbolt_ffi.InternalError: boom": "sdk_error",
        "TypeError: argument must be str, not int": "signature",
    }
    for line, expected in cases.items():
        assert classify.classify_attempt(attempt(TB.format(line))) == expected, line
    assert classify.classify_attempt(attempt(TB.format("passbolt.PassboltError.Auth: Login initiation failed (500): An Internal Error Has Occurred"))) == "infra"
    assert classify.classify_attempt(attempt(TB.format("passbolt_ffi.passbolt_ffi.PassboltFfiError.Api: status=500, reason='login failed'"))) == "infra"
    assert classify.classify_attempt(attempt(TB.format("passbolt.PassboltError.Api: API error (500): share failed"))) == "sdk_error"
    assert classify.classify_attempt(attempt(code=None)) == "format"
    assert classify.classify_attempt(attempt(timed_out=True)) == "timeout"
    assert classify.classify_attempt(attempt("error: boom")) == "exit_nonzero"
    assert classify.classify_attempt(attempt("", exit_code=0)) == "wrong_output"
    assert classify.classify_attempt(attempt("", exit_code=0, passed=True)) == "none"


def test_chained_traceback_uses_last():
    stderr = TB.format("KeyError: 'a'") + "\nDuring handling of the above exception, another exception occurred:\n\n" + TB.format("AttributeError: x")
    assert classify.final_exception(stderr) == ("AttributeError", "x")


def test_stats():
    lo, hi = wilson(5, 10)
    assert abs(lo - 0.2366) < 1e-3 and abs(hi - 0.7634) < 1e-3
    assert math.isnan(wilson(0, 0)[0])
    assert abs(fisher_exact(1, 9, 11, 3) - 0.002759) < 1e-5
    assert abs(fisher_exact(5, 5, 5, 5) - 1.0) < 1e-9
    diff, lo, hi = newcombe_diff(2, 10, 8, 10)
    assert abs(diff - 0.6) < 1e-9 and lo < diff < hi and lo > 0


def run_row(model, sdk, task, rep, success, first, classes):
    return {"model": model, "sdk": sdk, "task": task, "rep": rep, "success": success, "first_try": first,
            "attempts": len(classes), "prompt_tokens": 100, "completion_tokens": 10, "duration_s": 5.0,
            "temperature": 0.6, "num_ctx": 16384,
            "attempts_detail": [attempt(TB.format("AttributeError: a")) if c == "attribute" else attempt(exit_code=0, passed=(c == "none")) for c in classes]}


def test_report_and_overrides(tmp_path):
    rows = [run_row("m", "before", "t1", r, False, False, ["attribute"] * 3) for r in range(4)]
    rows += [run_row("m", "after", "t1", r, True, True, ["none"]) for r in range(4)]
    results = tmp_path / "r.jsonl"
    results.write_text("\n".join(json.dumps(r) for r in rows))
    overrides = tmp_path / "o.csv"
    overrides.write_text("model,sdk,task,rep,attempt,error_class\nm,before,t1,0,final,signature\n")
    out = tmp_path / "rep"
    assert report.main([str(results), "--out-dir", str(out), "--overrides", str(overrides)]) == 0
    md = (out / "report.md").read_text()
    assert "+100 pts" in md and "0/4" in md and "4/4" in md
    chart = json.loads((out / "chart.json").read_text())
    assert chart["data"][0]["after_final"] == 100.0 and chart["data"][0]["before_final"] == 0.0
    assert (out / "report.csv").read_text().startswith("model,sdk,n")
    runs = [classify.reclassify(r, classify.load_overrides(overrides)) for r in rows]
    classes, table = classify.count_table(runs)
    assert table[("m", "before")]["attribute"] == 3 and table[("m", "before")]["signature"] == 1


def test_report_shows_the_third_version(tmp_path):
    rows = [run_row("m", "before", "t1", r, False, False, ["attribute"] * 3) for r in range(2)]
    rows += [run_row("m", "after", "t1", r, True, False, ["attribute", "none"]) for r in range(2)]
    rows += [run_row("m", "after-2", "t1", r, True, True, ["none"]) for r in range(2)]
    results = tmp_path / "r.jsonl"
    results.write_text("\n".join(json.dumps(r) for r in rows))
    out = tmp_path / "rep"
    assert report.main([str(results), "--out-dir", str(out)]) == 0
    md = (out / "report.md").read_text()
    assert "| task | model | before | after | after-2 |" in md
    assert "| t1 | m | 0/2 | 2/2 | 2/2 |" in md
    assert "| m | after-2 | 2 |" in md
    chart = json.loads((out / "chart.json").read_text())
    assert chart["data"][0]["after-2_first_try"] == 100.0


def test_load_runs_reads_gzip(tmp_path):
    import gzip

    records = [{"model": "m", "sdk": "before", "task": "t", "rep": 0},
               {"model": "m", "sdk": "after", "task": "t", "rep": 0}]
    text = "\n".join(json.dumps(r) for r in records) + "\n\n"
    plain = tmp_path / "runs.jsonl"
    plain.write_text(text, encoding="utf-8")
    packed = tmp_path / "runs.jsonl.gz"
    with gzip.open(packed, "wt", encoding="utf-8") as handle:
        handle.write(text)
    assert classify.load_runs([packed]) == records
    assert classify.load_runs([plain, packed]) == records + records


def test_report_shows_the_fourth_version(tmp_path):
    rows = [run_row("m", v, "t1", r, v != "before", False, ["none"]) for v in ("before", "after-3") for r in range(2)]
    results = tmp_path / "r.jsonl"
    results.write_text("\n".join(json.dumps(r) for r in rows))
    out = tmp_path / "rep"
    assert report.main([str(results), "--out-dir", str(out)]) == 0
    md = (out / "report.md").read_text()
    assert "| task | model | before | after-3 |" in md
    assert "| t1 | m | 0/2 | 2/2 |" in md


def test_report_shows_the_fifth_version(tmp_path):
    rows = [run_row("m", v, "t1", r, v == "after-4", False, ["none"]) for v in ("after-3", "after-4") for r in range(2)]
    results = tmp_path / "r.jsonl"
    results.write_text("\n".join(json.dumps(r) for r in rows))
    out = tmp_path / "rep"
    assert report.main([str(results), "--out-dir", str(out)]) == 0
    md = (out / "report.md").read_text()
    assert "| task | model | after-3 | after-4 |" in md
    assert "| t1 | m | 0/2 | 2/2 |" in md


def test_report_shows_the_sixth_version(tmp_path):
    rows = [run_row("m", v, "t1", r, v == "after-5", False, ["none"]) for v in ("after-4", "after-5") for r in range(2)]
    results = tmp_path / "r.jsonl"
    results.write_text("\n".join(json.dumps(r) for r in rows))
    out = tmp_path / "rep"
    assert report.main([str(results), "--out-dir", str(out)]) == 0
    md = (out / "report.md").read_text()
    assert "| task | model | after-4 | after-5 |" in md


def test_report_shows_the_seventh_version(tmp_path):
    rows = [run_row("m", v, "t1", r, v == "after-6", False, ["none"]) for v in ("after-5", "after-6") for r in range(2)]
    results = tmp_path / "r.jsonl"
    results.write_text("\n".join(json.dumps(r) for r in rows))
    out = tmp_path / "rep"
    assert report.main([str(results), "--out-dir", str(out)]) == 0
    md = (out / "report.md").read_text()
    assert "| task | model | after-5 | after-6 |" in md
