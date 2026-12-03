"""Slice E2a: the ``/api/v1`` contract, its read-only access to artifacts, and the guarded run endpoint."""

from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import sys
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, get_args

import pytest
from fastapi.testclient import TestClient

from eval_lab import cli, runner
from eval_lab_api import app as app_module
from eval_lab_api import server
from eval_lab_api.app import ALLOWED_ORIGINS, DEFAULT_ARTIFACTS_DIR, create_app
from eval_lab_api.models import CaseItem, SeededDefectName
from eval_lab_api.store import ApiError, ArtifactStore

FAKE_SHA = "a" * 40
PROVENANCE = {
    "git_sha", "git_dirty", "dataset_version", "dataset_sha256", "calibration_sha256", "config_hash", "world_fingerprint",
}  # fmt: skip
TIERS = ["cheap", "mid", "frontier", "routed"]
API = "/api/v1"


@pytest.fixture(scope="module")
def artifacts(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Path]:
    """Real baseline and gate-proof artifacts, with the git state pinned."""
    root = tmp_path_factory.mktemp("artifacts")
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(runner, "git_state", lambda *a, **k: (FAKE_SHA, False))
        assert cli.main(["run", "--output-dir", str(root / "e1-baseline")]) == 0
        assert cli.main(["prove-gates", "--output-dir", str(root / "e1-gate-proof")]) == 0
        yield root


@pytest.fixture(scope="module")
def client(artifacts: Path) -> TestClient:
    return TestClient(create_app(artifacts))


@pytest.fixture
def copy(artifacts: Path, tmp_path: Path) -> Path:
    """A private copy that a test may damage."""
    root = tmp_path / "artifacts"
    shutil.copytree(artifacts, root, ignore=shutil.ignore_patterns("api-runs"))
    return root


def _get(client: TestClient, path: str, **params: Any) -> dict[str, Any]:
    response = client.get(API + path, params=params)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["synthetic"] is True
    return body


def _assert_error(response: Any, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    body = response.json()
    assert set(body) == {"synthetic", "error"} and body["synthetic"] is True
    assert set(body["error"]) == {"code", "message"} and body["error"]["code"] == code
    assert "Traceback" not in response.text and "site-packages" not in response.text


def _results(artifacts: Path) -> dict[str, Any]:
    return json.loads((artifacts / "e1-baseline" / "results.json").read_bytes())


def _files(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


# ------------------------------------------------------------------ contract


def test_health(client: TestClient, artifacts: Path) -> None:
    assert _get(client, "/health") == {
        "status": "ok",
        "synthetic": True,
        "baseline_ready": True,
        "gate_proof_ready": True,
        "ledger_ready": True,
        "provenance": _results(artifacts)["provenance"],
    }


def test_baseline_is_the_stored_report_without_the_per_case_data(client: TestClient, artifacts: Path) -> None:
    stored = _results(artifacts)
    for key in ("config", "pairwise_judgments", "case_results"):
        del stored[key]
    body = _get(client, "/baseline")
    assert body == stored
    assert set(body) == {
        "synthetic", "disclosure", "provenance", "overall_gate", "gates", "candidate_tier", "baseline_tier",
        "reference_tier", "defects", "tiers", "judge_calibration", "pairwise_candidate_vs_baseline",
    }  # fmt: skip
    assert set(body["provenance"]) == PROVENANCE and list(body["tiers"]) == TIERS
    assert round(body["judge_calibration"]["calibrated_kappa"], 4) == 0.8423
    assert round(body["judge_calibration"]["raw_kappa"], 4) == 0.4217


def test_cases_are_paged_and_filtered(client: TestClient, artifacts: Path) -> None:
    stored = [case for tier in _results(artifacts)["case_results"].values() for case in tier]
    first = _get(client, "/cases")
    assert (first["total"], first["limit"], first["offset"], len(first["items"])) == (len(stored), 50, 0, 50)
    assert set(first) == {"synthetic", "provenance", "total", "limit", "offset", "items"}
    assert all(set(item) == set(CaseItem.model_fields) for item in first["items"])

    paged = [i for offset in range(0, len(stored), 50) for i in _get(client, "/cases", offset=offset)["items"]]
    assert [(i["tier"], i["case_id"], i["rubric_total"]) for i in paged] == [
        (c["tier"], c["case_id"], c["rubric"]["total"]) for c in stored
    ]

    for filters in (
        {"tier": "routed"},
        {"category": "resilience"},
        {"outcome": "tool_error"},
        {"passed": False},
        {"tier": "cheap", "category": "normal", "outcome": "answered", "passed": True},
    ):
        expected = [c for c in stored if all(c[k] == v for k, v in filters.items())]
        body = _get(client, "/cases", limit=200, **filters)
        assert expected and body["total"] == len(expected)
        assert [(i["tier"], i["case_id"]) for i in body["items"]] == [(c["tier"], c["case_id"]) for c in expected]


def test_case_detail(client: TestClient, artifacts: Path) -> None:
    stored = [c for tier in _results(artifacts)["case_results"].values() for c in tier if c["case_id"] == "N01"]
    body = _get(client, "/cases/N01")
    assert set(body) == {"synthetic", "provenance", "case_id", "category", "tiers"}
    assert body["tiers"] == stored and [t["tier"] for t in stored] == TIERS
    assert _get(client, "/cases/N01", tier="mid")["tiers"] == [stored[1]]


def test_runs_match_the_stored_summaries(client: TestClient, artifacts: Path) -> None:
    summaries = {s["run_id"]: s for s in _results(artifacts)["tiers"].values()}
    runs = _get(client, "/runs")["runs"]
    assert {r["run_id"] for r in runs} == set(summaries)
    for run in runs:
        assert set(run) == {
            "run_id", "tier", "git_sha", "dataset_version", "dataset_sha256", "calibration_sha256", "config_hash",
            "synthetic", "metadata", "span_count", "outcome_count", "success_count", "total_cost_usd",
            "cost_per_successful_outcome_usd",
        }  # fmt: skip
        summary = summaries[run["run_id"]]
        assert run["synthetic"] is True and run["git_sha"] == FAKE_SHA and run["metadata"]["git_dirty"] is False
        assert run["outcome_count"] == summary["n_cases"] and run["span_count"] > run["outcome_count"]
        assert run["total_cost_usd"] == pytest.approx(summary["total_cost_usd"], abs=1e-6)
        assert run["cost_per_successful_outcome_usd"] == pytest.approx(run["total_cost_usd"] / run["success_count"])


def test_a_run_without_a_success_has_no_cost_per_success(copy: Path) -> None:
    db = sqlite3.connect(copy / "e1-baseline" / runner.LEDGER_FILE)
    with db:
        db.execute("UPDATE outcomes SET success = 0")
    db.close()
    runs = _get(TestClient(create_app(copy)), "/runs")["runs"]
    assert {(r["success_count"], r["cost_per_successful_outcome_usd"]) for r in runs} == {(0, None)}


def test_spans_are_paged_in_order(client: TestClient) -> None:
    run = next(r for r in _get(client, "/runs")["runs"] if r["tier"] == "routed")
    path = f"/runs/{run['run_id']}/spans"
    everything: list[dict[str, Any]] = []
    while len(everything) < run["span_count"]:
        body = _get(client, path, limit=100, offset=len(everything))
        assert set(body) == {"synthetic", "run_id", "total_spans", "limit", "offset", "spans", "outcomes"}
        assert body["total_spans"] == run["span_count"] and body["spans"]
        everything += body["spans"]
    assert len({s["span_id"] for s in everything}) == run["span_count"]
    order = [(s["case_id"], s["start_ms"], s["span_id"]) for s in everything]
    assert order == sorted(order)
    assert set(everything[0]) == {
        "span_id", "run_id", "case_id", "name", "kind", "start_ms", "total_latency_ms", "ttft_ms", "tokens_per_sec",
        "prompt_cache_hit", "cached_tokens", "cache_cost_savings_usd", "input_tokens", "output_tokens", "cost_usd",
        "attributes",
    }  # fmt: skip
    assert all(type(s["attributes"]) is dict for s in everything)

    one = _get(client, path, case_id="N01")
    assert one["limit"] == 200 and one["spans"] == [s for s in everything if s["case_id"] == "N01"]
    assert one["outcomes"] == [{"run_id": run["run_id"], "case_id": "N01", "success": True}]


def test_gate_proof_leaves_out_what_a_row_does_not_have(client: TestClient, artifacts: Path) -> None:
    stored = json.loads((artifacts / "e1-gate-proof" / "gate_proof.json").read_bytes())
    stored["provenance"] = {k: v for k, v in stored["provenance"].items() if k in PROVENANCE}
    body = _get(client, "/gate-proof")
    assert body == stored and body["proven"] is True and len(body["rows"]) == 8
    assert "failed_gates" not in body["rows"][0] and "failed_gates" in body["rows"][1]


# -------------------------------------------------------------------- errors


@pytest.mark.parametrize(
    ("path", "status", "code"),
    [
        ("/cases/Z99", 404, "case_not_found"),
        ("/runs/routed-000000000000/spans", 404, "run_not_found"),
        ("/nothing", 404, "not_found"),
        ("/cases/..%2F..%2Fsecrets", 404, "not_found"),
        ("/runs/..%2F..%2Fe1-baseline/spans", 404, "not_found"),
        ("/cases/n01", 422, "invalid_request"),
        ("/cases/N01%0A", 422, "invalid_request"),
        ("/cases/..%5Cresults", 422, "invalid_request"),
        ("/cases/N01?tier=huge", 422, "invalid_request"),
        ("/runs/latest/spans", 422, "invalid_request"),
        ("/runs/routed-000000000000/spans?case_id=x", 422, "invalid_request"),
        ("/runs/routed-000000000000/spans?limit=501", 422, "invalid_request"),
        ("/runs/routed-000000000000/spans?offset=-1", 422, "invalid_request"),
        (f"/runs/routed-000000000000/spans?offset={2**63}", 422, "invalid_request"),
        ("/cases?limit=0", 422, "invalid_request"),
        ("/cases?limit=201", 422, "invalid_request"),
        ("/cases?offset=-1", 422, "invalid_request"),
        ("/cases?category=gossip", 422, "invalid_request"),
        ("/cases?outcome=maybe", 422, "invalid_request"),
        ("/cases?passed=perhaps", 422, "invalid_request"),
    ],
)
def test_bad_requests_use_the_error_envelope(client: TestClient, path: str, status: int, code: str) -> None:
    _assert_error(client.get(API + path), status, code)


def test_validation_errors_do_not_repeat_the_input(client: TestClient) -> None:
    response = client.post(f"{API}/eval/run", json={"defect": "<script>", "<b>key</b>": 1})
    _assert_error(response, 422, "invalid_request")
    assert "script" not in response.text and "<b>" not in response.text


DATA_PATHS = ["/baseline", "/cases", "/cases/N01", "/gate-proof", "/runs", "/runs/routed-000000000000/spans"]
DATA_LABELS = ["baseline", "baseline", "baseline", "gate_proof", "ledger", "ledger"]


def test_missing_artifacts_are_reported_as_unavailable(tmp_path: Path) -> None:
    root = tmp_path / "artifacts"
    client = TestClient(create_app(root))
    health = _get(client, "/health")
    assert health["provenance"] is None
    assert not (health["baseline_ready"] or health["gate_proof_ready"] or health["ledger_ready"])
    for path, label in zip(DATA_PATHS, DATA_LABELS, strict=True):
        _assert_error(client.get(API + path), 503, f"{label}_unavailable")
    assert not root.exists()  # reading creates nothing, least of all an empty ledger


def test_damaged_artifacts_are_reported_as_invalid(copy: Path) -> None:
    (copy / "e1-baseline" / "results.json").write_bytes(b'{"synthetic": false}')
    (copy / "e1-baseline" / runner.LEDGER_FILE).write_bytes(b"not a database" * 100)
    (copy / "e1-gate-proof" / "gate_proof.json").write_bytes(b"{")
    client = TestClient(create_app(copy))
    assert _get(client, "/health")["ledger_ready"] is False
    for path, label in zip(DATA_PATHS, DATA_LABELS, strict=True):
        _assert_error(client.get(API + path), 503, f"{label}_invalid")


def test_an_unexpected_failure_leaks_nothing(copy: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def explode(*_: object, **__: object) -> None:
        raise RuntimeError("secret detail")

    monkeypatch.setattr(app_module, "write_artifacts", explode)
    client = TestClient(create_app(copy), raise_server_exceptions=False)
    for _ in range(2):  # the second call also shows that the lock was released
        response = client.post(f"{API}/eval/run", json={"defect": None})
        _assert_error(response, 503, "internal_error")
        assert "secret" not in response.text


# ------------------------------------------------------------------ security


@pytest.mark.parametrize("origin", ALLOWED_ORIGINS)
def test_cors_allows_the_local_frontends(client: TestClient, origin: str) -> None:
    preflight = {"Origin": origin, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type"}
    for response in (
        client.get(f"{API}/health", headers={"Origin": origin}),
        client.options(f"{API}/eval/run", headers=preflight),
    ):
        assert response.status_code == 200
        assert response.headers["access-control-allow-origin"] == origin
        assert "access-control-allow-credentials" not in response.headers


@pytest.mark.parametrize(
    "origin",
    ["https://evil.example", "null", "http://localhost:3000", "https://localhost:5173", "http://localhost:5173.evil.example"],
)
def test_cors_rejects_other_origins(client: TestClient, artifacts: Path, origin: str) -> None:
    before = _files(artifacts)
    read = client.get(f"{API}/health", headers={"Origin": origin})
    preflight = client.options(f"{API}/eval/run", headers={"Origin": origin, "Access-Control-Request-Method": "POST"})
    _assert_error(preflight, 400, "cors_rejected")
    run = client.post(f"{API}/eval/run", json={"defect": None}, headers={"Origin": origin})
    _assert_error(run, 400, "origin_not_allowed")
    assert all("access-control-allow-origin" not in r.headers for r in (read, preflight, run))
    assert _files(artifacts) == before


def test_there_are_no_docs_pages_and_telemetry_cannot_be_switched_on(
    artifacts: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FASTAPI_OTEL_AUTO_CONFIGURE", "true")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:9")
    with TestClient(create_app(artifacts)) as client:  # runs the startup that would add exporters
        for path in ("/docs", "/redoc", "/openapi.json"):
            _assert_error(client.get(path), 404, "not_found")


def test_the_ledger_connection_rejects_writes(copy: Path) -> None:
    store = ArtifactStore(copy)
    before = _files(copy)
    for statement in ("DELETE FROM spans", "UPDATE outcomes SET success = 0", "CREATE TABLE t (a)", "DROP TABLE runs"):
        with store.ledger() as db:
            assert db.execute("PRAGMA query_only").fetchone()[0] == 1
            with pytest.raises(sqlite3.OperationalError, match="readonly"):
                db.execute(statement)
            db.execute("PRAGMA query_only = OFF")  # the file itself is still opened read-only
            with pytest.raises(sqlite3.OperationalError, match="readonly"):
                db.execute(statement)
    assert _files(copy) == before


def test_the_ledger_opens_from_a_path_with_url_characters(copy: Path) -> None:
    root = copy.rename(copy.with_name("a #b%20c&mode=rw"))
    assert len(ArtifactStore(root).runs().runs) == 4


def _link_dir(link: Path, target: Path) -> None:
    if sys.platform == "win32":  # a junction needs no privilege, unlike a symlink
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)
    else:
        link.symlink_to(target, target_is_directory=True)


def test_links_out_of_the_artifacts_directory_are_not_followed(artifacts: Path, tmp_path: Path) -> None:
    root, outside = tmp_path / "artifacts", tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    _link_dir(root / "e1-baseline", artifacts / "e1-baseline")
    _link_dir(root / "e1-gate-proof", artifacts / "e1-gate-proof")
    _link_dir(root / "api-runs", outside)
    assert (root / "e1-baseline" / "results.json").is_file()
    client = TestClient(create_app(root))
    for path in DATA_PATHS:
        assert client.get(API + path).status_code == 503
    _assert_error(client.post(f"{API}/eval/run", json={"defect": None}), 503, "storage_unavailable")
    assert list(outside.iterdir()) == []


def test_api_runs_may_not_be_a_link_to_the_baseline(copy: Path) -> None:
    before = _files(copy / "e1-baseline")
    _link_dir(copy / "api-runs", copy / "e1-baseline")
    with pytest.raises(ApiError) as error:
        ArtifactStore(copy).new_run_dir()
    assert error.value.code == "storage_unavailable"
    assert _files(copy / "e1-baseline") == before


# ------------------------------------------------------------------ eval/run


def test_the_defect_names_match_the_command_line() -> None:
    assert get_args(SeededDefectName) == tuple(cli.SEEDED_DEFECTS)


@pytest.mark.parametrize("defect", [None, "disable_acl"])
def test_a_run_writes_only_to_its_own_directory(
    artifacts: Path, copy: Path, defect: str | None
) -> None:
    before = _files(copy.parent)
    client = TestClient(create_app(copy))
    bodies = []
    for _ in range(2):
        response = client.post(f"{API}/eval/run", json={"defect": defect}, headers={"Origin": ALLOWED_ORIGINS[0]})
        assert response.status_code == 200, response.text
        bodies.append(response.json())
    tags = {body.pop("run_tag") for body in bodies}
    assert len(tags) == 2 and bodies[0] == bodies[1]

    body = bodies[0]
    assert set(body) == {
        "synthetic", "defect", "overall_gate", "gates", "provenance", "candidate_tier", "routed_summary",
    }  # fmt: skip
    stored = _results(artifacts)
    assert body["synthetic"] is True and body["defect"] == defect and body["candidate_tier"] == "routed"
    assert body["provenance"] == stored["provenance"] and body["routed_summary"]["tier"] == "routed"
    if defect is None:
        assert body["overall_gate"] == "pass" and body["routed_summary"] == stored["tiers"]["routed"]
    else:
        assert body["overall_gate"] == "fail"
        assert "hard_invariants" in {g["gate"] for g in body["gates"] if g["status"] == "fail"}

    after = _files(copy.parent)
    assert {name: after[name] for name in before} == before
    assert set(after) - set(before) == {
        f"artifacts/api-runs/{tag}/{name}" for tag in tags for name in ("report.md", "results.json", runner.LEDGER_FILE)
    }


@pytest.mark.parametrize(
    "body",
    [
        {"defect": "drop_tables"},
        {"defect": "../e1-baseline"},
        {"defect": ["disable_acl"]},
        {"defect": None, "output_dir": "C:/"},
        [],
    ],
)
def test_invalid_run_requests_start_nothing(copy: Path, body: object) -> None:
    response = TestClient(create_app(copy)).post(f"{API}/eval/run", json=body)
    _assert_error(response, 422, "invalid_request")
    assert not (copy / "api-runs").exists()


def test_a_second_run_is_refused_while_one_is_running(copy: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    started, resume = threading.Event(), threading.Event()
    real = app_module.write_artifacts

    def held(*args: Any, **kwargs: Any) -> Any:
        started.set()
        assert resume.wait(30)
        return real(*args, **kwargs)

    monkeypatch.setattr(app_module, "write_artifacts", held)
    client = TestClient(create_app(copy))
    with ThreadPoolExecutor(1) as pool:
        first = pool.submit(client.post, f"{API}/eval/run", json={"defect": None})
        try:
            assert started.wait(30)
            _assert_error(client.post(f"{API}/eval/run", json={"defect": "disable_acl"}), 409, "eval_busy")
            assert _get(client, "/health")["baseline_ready"] is True  # reads are not blocked
        finally:
            resume.set()
        assert first.result(60).status_code == 200
    assert len(list((copy / "api-runs").iterdir())) == 1
    assert client.post(f"{API}/eval/run", json={"defect": None}).status_code == 200


# -------------------------------------------------------------------- server


def test_the_server_binds_to_loopback_unless_told_otherwise(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(server.uvicorn, "run", lambda _app, **kwargs: calls.append(kwargs))
    server.main([])
    server.main(["--host", "0.0.0.0", "--port", "9000", "--artifacts-dir", str(tmp_path)])
    assert [(c["host"], c["port"]) for c in calls] == [("127.0.0.1", 8000), ("0.0.0.0", 9000)]
    assert DEFAULT_ARTIFACTS_DIR == runner.REPO_ROOT / "artifacts"
