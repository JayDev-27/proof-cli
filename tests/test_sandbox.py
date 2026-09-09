from proof.sandbox import run_reproduction_test


def test_passing_test_reports_passed():
    result = run_reproduction_test("assert 1 + 1 == 2", ".")
    assert result.status == "PASSED"


def test_failing_test_reports_failed():
    result = run_reproduction_test("assert False, 'vulnerability reproduced'", ".")
    assert result.status == "FAILED"
    assert "vulnerability reproduced" in result.output


def test_timeout_is_enforced():
    result = run_reproduction_test("import time; time.sleep(5)", ".", timeout=1)
    assert result.status == "TIMEOUT"


def test_empty_test_is_an_error():
    result = run_reproduction_test("", ".")
    assert result.status == "ERROR"
