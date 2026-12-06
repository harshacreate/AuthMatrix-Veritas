import pytest
from authz_tests import runner

def test_ci_gate_rejects_failed_secure_control(monkeypatch, capsys):
    result = runner.evaluate()
    result["secure"]["secure"] = False
    monkeypatch.setattr(runner, "evaluate", lambda: result)
    with pytest.raises(SystemExit) as error:
        runner.main(["--check", "--json"])
    assert error.value.code == 1

def test_ci_gate_accepts_expected_controls(capsys):
    with pytest.raises(SystemExit) as error:
        runner.main(["--check"])
    assert error.value.code == 0
