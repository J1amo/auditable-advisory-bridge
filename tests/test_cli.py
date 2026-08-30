from __future__ import annotations

from auditable_advisory_bridge import cli


def passing_report() -> dict[str, object]:
    return {
        "overall": "pass",
        "target_model": "gpt-5.6-sol",
        "observed_model": "gpt-5.6-sol",
        "core": {"status": "pass"},
        "routes": {
            "advisory": {"status": "unknown"},
            "relay": {"status": "pass"},
        },
        "issues": [],
    }


def test_root_help(capsys) -> None:
    assert cli.main(["--help"]) == 0
    output = capsys.readouterr().out
    assert "Local-first control plane" in output
    assert "devspace" not in output.lower()


def test_root_version(capsys) -> None:
    assert cli.main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == "advisory-bridge 0.1.0"


def test_advisory_alias(monkeypatch) -> None:
    seen = {}

    def fake_main(values):
        seen["values"] = values
        return 0

    from auditable_advisory_bridge import advisory

    monkeypatch.setattr(advisory, "main", fake_main)
    assert cli.main(["advisory", "export", "--session-id", "x"]) == 0
    assert seen["values"][0] == "export-message"


def test_relay_alias(monkeypatch) -> None:
    seen = {}

    def fake_main(values):
        seen["values"] = values
        return 0

    from auditable_advisory_bridge import relay

    monkeypatch.setattr(relay, "main", fake_main)
    assert cli.main(["relay", "import", "--task-id", "x", "--from-file", "answer.md"]) == 0
    assert seen["values"][0] == "import-return"


def test_context_command_dispatches_to_context_module(monkeypatch) -> None:
    seen = {}

    def fake_main(values):
        seen["values"] = values
        return 0

    from auditable_advisory_bridge import context

    monkeypatch.setattr(context, "main", fake_main)
    assert cli.main(["context", "status", "--session-id", "x"]) == 0
    assert seen["values"] == ["status", "--session-id", "x"]


def test_transport_command_dispatches_to_transport_module(monkeypatch) -> None:
    seen = {}

    def fake_main(values):
        seen["values"] = values
        return 0

    from auditable_advisory_bridge import transport

    monkeypatch.setattr(transport, "main", fake_main)
    assert cli.main(["transport", "verify"]) == 0
    assert seen["values"] == ["verify"]


def test_status_forwards_explicit_route_requirements(monkeypatch, capsys) -> None:
    from auditable_advisory_bridge import health

    seen = {}

    def fake_collect_health(**kwargs):
        seen.update(kwargs)
        return passing_report()

    monkeypatch.setattr(health, "collect_health", fake_collect_health)
    assert cli.main(["status", "--json", "--require", "relay"]) == 0
    assert seen["mode"] == "status"
    assert seen["required_routes"] == ["relay"]
    assert '"overall": "pass"' in capsys.readouterr().out
