"""Slice E2a: the ``/api/v1`` contract, its read-only access to artifacts, and the guarded run endpoint."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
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
from eval_lab_api import store as store_module
from eval_lab_api.app import ALLOWED_ORIGINS, DEFAULT_ARTIFACTS_DIR, MAX_BODY_BYTES, create_app
from eval_lab_api.models import CaseItem, SeededDefectName
from eval_lab_api.store import MAX_RUNS, ApiError, ArtifactStore

FAKE_SHA = "a" * 40
PROVENANCE = {
    "git_sha", "git_dirty", "dataset_version", "dataset_sha256", "calibration_sha256", "config_hash", "world_fingerprint",
}  # fmt: skip
TIERS = ["cheap", "mid", "frontier", "routed"]
API = "/api/v1"


def _client(root: Path, **kwargs: Any) -> TestClient:
    return TestClient(create_app(root, **kwargs), base_url="http://127.0.0.1:8000")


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
    return _client(artifacts)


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


def _entries(root: Path) -> dict[str, bytes | None]:
    """Everything under ``root``, directories too, so that an empty one left behind shows."""
    return {p.relative_to(root).as_posix(): p.read_bytes() if p.is_file() else None for p in root.rglob("*")}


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
    runs = _get(_client(copy), "/runs")["runs"]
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
    client = _client(root)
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
    client = _client(copy)
    assert _get(client, "/health")["ledger_ready"] is False
    for path, label in zip(DATA_PATHS, DATA_LABELS, strict=True):
        _assert_error(client.get(API + path), 503, f"{label}_invalid")


@pytest.mark.parametrize("origin", [None, *ALLOWED_ORIGINS])
def test_an_unexpected_failure_leaks_nothing_and_keeps_its_cors_headers(
    copy: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, origin: str | None
) -> None:
    def explode(*_: object, **__: object) -> None:
        raise RuntimeError("secret detail")

    monkeypatch.setattr(app_module, "write_artifacts", explode)
    client = _client(copy)
    for _ in range(2):  # the second call also shows that the lock was released
        response = client.post(f"{API}/eval/run", json={"defect": None}, headers={"Origin": origin} if origin else {})
        _assert_error(response, 503, "internal_error")
        assert "secret" not in response.text
        assert response.headers.get("access-control-allow-origin") == origin
    ours = [r for r in caplog.records if r.name == app_module.__name__]
    assert [r.getMessage() for r in ours] == ["Unexpected API failure: type=RuntimeError"] * 2
    assert "secret" not in caplog.text and "Traceback" not in caplog.text


@pytest.mark.parametrize("fail_on", ["receive", "http.response.body"])
def test_a_failure_outside_the_endpoint_is_logged_by_type_only(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, fail_on: str
) -> None:
    sent: list[str] = []

    async def receive() -> dict[str, Any]:
        if fail_on == "receive":
            raise RuntimeError("secret detail")
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: Any) -> None:
        sent.append(message["type"])
        if message["type"] == fail_on:
            raise RuntimeError("secret detail")

    asyncio.run(create_app(tmp_path)(_scope("GET", "/health", {}), receive, send))  # raises nothing for the server to log
    assert sent == ["http.response.start", "http.response.body"]
    assert "Unexpected API failure: type=RuntimeError" in caplog.text
    assert "secret" not in caplog.text and "Traceback" not in caplog.text


def test_an_unexpected_failure_gives_an_untrusted_origin_no_cors_header(copy: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def explode(*_: object) -> None:
        raise RuntimeError("secret detail")

    monkeypatch.setattr(ArtifactStore, "runs", explode)
    client = _client(copy)
    for origin in ("https://evil.example", "null"):
        response = client.get(f"{API}/runs", headers={"Origin": origin})
        _assert_error(response, 503, "internal_error")
        assert "access-control-allow-origin" not in response.headers and "secret" not in response.text
    allowed = client.get(f"{API}/runs", headers={"Origin": ALLOWED_ORIGINS[0]})
    _assert_error(allowed, 503, "internal_error")
    assert allowed.headers["access-control-allow-origin"] == ALLOWED_ORIGINS[0]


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


def _scope(method: str, path: str, headers: dict[str, str]) -> dict[str, Any]:
    raw = [(k.lower().encode(), v.encode()) for k, v in {"Host": "127.0.0.1:8000", **headers}.items()]
    return {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http",
        "path": API + path, "raw_path": (API + path).encode(), "root_path": "", "query_string": b"", "headers": raw,
        "client": None, "server": None,
    }  # fmt: skip


def _post_raw(root: Path, headers: dict[str, str], chunks: list[bytes]) -> tuple[int, dict[str, Any], dict[str, str], int]:
    """POST straight to the ASGI app. Returns status, body, headers and how many chunks the server took."""
    taken = 0
    sent: list[Any] = []

    async def receive() -> dict[str, Any]:
        nonlocal taken
        assert taken < len(chunks), "the server read past the end of the body"
        taken += 1
        return {"type": "http.request", "body": chunks[taken - 1], "more_body": taken < len(chunks)}

    async def send(message: Any) -> None:
        sent.append(message)

    asyncio.run(create_app(root)(_scope("POST", "/eval/run", headers), receive, send))
    body = json.loads(b"".join(m.get("body", b"") for m in sent))
    return sent[0]["status"], body, {k.decode(): v.decode() for k, v in sent[0]["headers"]}, taken


JSON_TYPE = {"Content-Type": "application/json"}


def test_a_body_that_declares_too_much_is_refused_unread(tmp_path: Path) -> None:
    headers = {**JSON_TYPE, "Content-Length": str(MAX_BODY_BYTES + 1), "Origin": ALLOWED_ORIGINS[0]}
    status, body, sent, taken = _post_raw(tmp_path, headers, [b" " * (MAX_BODY_BYTES + 1)])
    assert (status, body["synthetic"], body["error"]["code"], taken) == (413, True, "payload_too_large", 0)
    assert sent["access-control-allow-origin"] == ALLOWED_ORIGINS[0]
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("declared", [{"Transfer-Encoding": "chunked"}, {"Content-Length": "2"}, {"Content-Length": "many"}])
def test_a_streamed_body_is_cut_off_at_the_limit(tmp_path: Path, declared: dict[str, str]) -> None:
    status, body, _, taken = _post_raw(tmp_path, {**JSON_TYPE, **declared}, [b" " * 1024] * 1000)
    assert (status, body["error"]["code"]) == (413, "payload_too_large")
    assert taken == MAX_BODY_BYTES // 1024 + 1
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("declared", [{"Transfer-Encoding": "chunked"}, {"Content-Length": str(10**9)}])
def test_an_untrusted_origin_is_refused_before_its_body_is_read(tmp_path: Path, declared: dict[str, str]) -> None:
    headers = {**JSON_TYPE, **declared, "Origin": "https://evil.example"}
    status, body, sent, taken = _post_raw(tmp_path, headers, [b" " * 1024] * 1000)
    assert (status, body["error"]["code"], taken) == (400, "origin_not_allowed", 0)
    assert "access-control-allow-origin" not in sent
    assert list(tmp_path.iterdir()) == []


def test_a_body_of_exactly_the_limit_still_reaches_the_endpoint(copy: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[Any] = []

    def record(_: Path, defects: Any) -> None:
        seen.append(defects)
        raise ApiError(503, "stopped", "Stopped by the test.")

    monkeypatch.setattr(app_module, "write_artifacts", record)
    content = b'{"defect": "disable_acl"}'.ljust(MAX_BODY_BYTES)
    client = _client(copy)
    _assert_error(client.post(f"{API}/eval/run", content=content, headers=JSON_TYPE), 503, "stopped")
    _assert_error(client.post(f"{API}/eval/run", content=iter([content[:9], content[9:]]), headers=JSON_TYPE), 503, "stopped")
    assert seen == [("disable_acl",)] * 2
    _assert_error(client.post(f"{API}/eval/run", content=content + b" ", headers=JSON_TYPE), 413, "payload_too_large")
    _assert_error(client.post(f"{API}/eval/run", content=iter([content, b" "]), headers=JSON_TYPE), 413, "payload_too_large")
    assert len(seen) == 2


@pytest.mark.parametrize(
    "host", ["127.0.0.1", "127.0.0.1:8000", "localhost", "LocalHost:5173", "[::1]", "[::1]:8000", "[0:0:0:0:0:0:0:1]:8000"]
)
def test_loopback_hosts_are_served(client: TestClient, host: str) -> None:
    assert client.get(f"{API}/health", headers={"Host": host}).status_code == 200


@pytest.mark.parametrize(
    "host",
    [
        "evil.example", "evil.example:8000", "testserver", "0.0.0.0:8000", "192.168.1.20", "127.0.0.1.evil.example",
        "localhost.evil.example", "evil.example#localhost", "localhost@evil.example", "localhost:8000:80", "localhost:",
        "localhost:x", "::1", "[::1", "[localhost]", "localhost, evil.example", "",
    ],
)  # fmt: skip
def test_other_hosts_are_refused(client: TestClient, artifacts: Path, host: str) -> None:
    before = _files(artifacts)
    preflight = {"Origin": ALLOWED_ORIGINS[0], "Access-Control-Request-Method": "POST"}
    for response in (
        client.get(f"{API}/health", headers={"Host": host}),
        client.post(f"{API}/eval/run", json={"defect": None}, headers={"Host": host}),
        client.options(f"{API}/eval/run", headers={"Host": host, **preflight}),
    ):
        _assert_error(response, 400, "host_not_allowed")
        assert "evil" not in response.text
    assert _files(artifacts) == before


def test_two_host_headers_are_refused(client: TestClient) -> None:
    headers = [("Host", "127.0.0.1"), ("Host", "evil.example")]
    _assert_error(client.get(f"{API}/health", headers=headers), 400, "host_not_allowed")


@pytest.mark.parametrize(
    ("configured", "header"),
    [("lab.internal", "Lab.Internal:8000"), ("192.168.1.20", "192.168.1.20:8000"), ("fd00::0:1", "[fd00::1]:8000")],
)
def test_a_configured_host_is_served_beside_loopback(artifacts: Path, configured: str, header: str) -> None:
    client = _client(artifacts, host=configured)
    for host, status in ((header, 200), ("localhost:8000", 200), ("evil.example", 400)):
        assert client.get(f"{API}/health", headers={"Host": host}).status_code == status


def test_there_are_no_docs_pages_and_telemetry_cannot_be_switched_on(
    artifacts: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FASTAPI_OTEL_AUTO_CONFIGURE", "true")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:9")
    with _client(artifacts) as client:  # runs the startup that would add exporters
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
    client = _client(root)
    for path in DATA_PATHS:
        assert client.get(API + path).status_code == 503
    _assert_error(client.post(f"{API}/eval/run", json={"defect": None}), 503, "storage_unavailable")
    assert list(outside.rglob("*")) == []


def _assert_no_run_dir(store: ArtifactStore, code: str = "storage_unavailable") -> None:
    with pytest.raises(ApiError) as error, store.open_run_dir():
        pytest.fail("the run directory was opened")
    assert (error.value.status, error.value.code) == (503, code)


def test_api_runs_may_not_be_a_link_to_the_baseline(copy: Path) -> None:
    before = _entries(copy / "e1-baseline")
    _link_dir(copy / "api-runs", copy / "e1-baseline")
    _assert_no_run_dir(ArtifactStore(copy))
    assert _entries(copy / "e1-baseline") == before


def test_the_artifacts_directory_may_not_become_a_link(copy: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    store = ArtifactStore(copy)
    copy.rename(tmp_path / "moved")
    _link_dir(copy, outside)
    _assert_no_run_dir(store)
    assert list(outside.rglob("*")) == []


def test_api_runs_may_not_be_a_file(copy: Path) -> None:
    (copy / "api-runs").write_bytes(b"")
    _assert_no_run_dir(ArtifactStore(copy))


def _swap(directory: Path, outside: Path) -> None:
    directory.rename(directory.with_name("moved"))
    _link_dir(directory, outside)


def _link_in_place(directory: Path, outside: Path) -> None:
    """Turn an existing empty directory into a junction. Nothing is renamed or deleted."""
    import _winapi

    other = directory.with_name("other")
    _winapi.CreateJunction(str(outside), str(other))
    data = _reparse(other)
    os.rmdir(other)
    _reparse(directory, data)


def _reparse(path: Path, data: bytes | None = None) -> bytes:
    """Read, or with ``data`` set, what a junction points to."""
    import ctypes
    from ctypes import wintypes

    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = wintypes.HANDLE
    access, share, flags = 0x100 if data else 0x80, 0x7, 0x02200000  # attributes only, so no share mode can refuse it
    handle = wintypes.HANDLE(k.CreateFileW(str(path), access, share, None, 3, flags, None))
    try:
        size, out = wintypes.DWORD(), ctypes.create_string_buffer(16384)
        code, sent, room = (0x900A4, data, 0) if data else (0x900A8, None, len(out))
        if not k.DeviceIoControl(handle, code, sent, len(data or b""), out, room, ctypes.byref(size), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return out.raw[: size.value]
    finally:
        k.CloseHandle(handle)


ATTACKS = [_swap, *([_link_in_place] if sys.platform == "win32" else [])]


@pytest.mark.parametrize("attack", ATTACKS)
@pytest.mark.parametrize("step", ["_make_dir", "_occupy"])
@pytest.mark.parametrize("target", [".", "api-runs"])
def test_a_link_made_while_the_run_directory_is_created_gets_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, attack: Any, step: str, target: str
) -> None:
    root, outside = tmp_path / "artifacts", tmp_path / "outside"
    root.mkdir(mode=0o755)
    outside.mkdir()
    store = ArtifactStore(root)
    victim = root / target
    real = getattr(store_module, step)
    results: list[str] = []

    def attacked(path: Path, *args: Any, **kwargs: Any) -> None:
        # Both steps write into ``victim``, after it was checked.
        if not results and (path if step == "_occupy" else path.parent) == victim:
            try:
                attack(victim, outside)
                results.append("done")
            except OSError:
                results.append("blocked")
        real(path, *args, **kwargs)

    monkeypatch.setattr(store_module, step, attacked)
    try:
        with store.open_run_dir() as run_dir:
            (run_dir / "result").write_bytes(b"x")
            assert run_dir.resolve(strict=True) == run_dir
    except ApiError as error:
        assert error.code == "storage_unavailable"
    assert len(results) == 1 and list(outside.rglob("*")) == []
    if sys.platform == "win32" and (attack is _swap or step == "_make_dir"):
        assert results == ["blocked"]


@pytest.mark.skipif(sys.platform != "win32", reason="an open directory can be renamed on POSIX")
def test_an_open_run_directory_cannot_be_moved_or_replaced(copy: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    store = ArtifactStore(copy)
    with store.open_run_dir() as run_dir:
        for directory in (run_dir, run_dir.parent, store.root, store.root.parent):
            with pytest.raises(OSError):
                directory.rename(directory.with_name("moved"))
            with pytest.raises(OSError):
                _link_in_place(directory, outside)
            with pytest.raises(OSError):
                directory.rmdir()
        report, _ = app_module.write_artifacts(run_dir)  # SQLite works inside the pinned directories
        assert report.overall == "pass"
    assert list(outside.rglob("*")) == []
    assert {p.name for p in run_dir.iterdir()} == {"report.md", "results.json", runner.LEDGER_FILE}
    assert [p.name for p in run_dir.parent.iterdir()] == [run_dir.name]
    run_dir.parent.rename(copy / "moved")  # everything is released afterwards


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no mode bits")
@pytest.mark.parametrize("shared", [".", "api-runs"])
def test_a_directory_that_others_can_write_to_is_refused(copy: Path, shared: str) -> None:
    (copy / "api-runs").mkdir(mode=0o700)
    (copy / shared).chmod(0o775)
    _assert_no_run_dir(ArtifactStore(copy))
    assert list((copy / "api-runs").iterdir()) == []


def test_an_existing_run_directory_is_never_reused(copy: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(secrets, "token_hex", lambda _: "0" * 16)
    store = ArtifactStore(copy)
    with store.open_run_dir() as run_dir:
        assert run_dir == store.root / "api-runs" / f"run-{'0' * 16}"
    _assert_no_run_dir(store)


def test_a_run_creates_a_missing_artifacts_directory(tmp_path: Path) -> None:
    with ArtifactStore(tmp_path / "artifacts").open_run_dir() as run_dir:
        assert run_dir.parent == tmp_path.resolve() / "artifacts" / "api-runs"


def test_stored_runs_are_limited(copy: Path) -> None:
    client = _client(copy, max_runs=2)
    for _ in range(2):
        assert client.post(f"{API}/eval/run", json={"defect": None}).status_code == 200
    before = _entries(copy)
    for _ in range(2):  # the lock was released
        response = client.post(f"{API}/eval/run", json={"defect": None}, headers={"Origin": ALLOWED_ORIGINS[0]})
        _assert_error(response, 503, "storage_quota_exceeded")
        assert response.headers["access-control-allow-origin"] == ALLOWED_ORIGINS[0]
    assert _entries(copy) == before
    assert _get(client, "/health")["baseline_ready"] is True

    shutil.rmtree(next((copy / "api-runs").iterdir()))
    assert client.post(f"{API}/eval/run", json={"defect": None}).status_code == 200


def test_twenty_runs_are_stored_by_default(copy: Path) -> None:
    for i in range(19):
        (copy / "api-runs" / f"run-{i}").mkdir(parents=True)
    store = ArtifactStore(copy)
    with store.open_run_dir():
        pass
    _assert_no_run_dir(store, "storage_quota_exceeded")
    assert len(list((copy / "api-runs").iterdir())) == MAX_RUNS == 20


# ------------------------------------------------------------------ eval/run


def test_the_defect_names_match_the_command_line() -> None:
    assert get_args(SeededDefectName) == tuple(cli.SEEDED_DEFECTS)


@pytest.mark.parametrize("defect", [None, "disable_acl"])
def test_a_run_writes_only_to_its_own_directory(
    artifacts: Path, copy: Path, defect: str | None
) -> None:
    before = _files(copy.parent)
    client = _client(copy)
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
    response = _client(copy).post(f"{API}/eval/run", json=body)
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
    client = _client(copy)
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
    apps: list[Any] = []
    monkeypatch.setattr(server.uvicorn, "run", lambda app, **kwargs: (apps.append(app), calls.append(kwargs)))
    server.main([])
    server.main(["--host", "0.0.0.0", "--port", "9000", "--artifacts-dir", str(tmp_path)])
    assert [(c["host"], c["port"]) for c in calls] == [("127.0.0.1", 8000), ("0.0.0.0", 9000)]
    assert DEFAULT_ARTIFACTS_DIR == runner.REPO_ROOT / "artifacts"

    server.main(["--host", "lab.internal"])
    statuses = [TestClient(app, base_url="http://lab.internal:8000").get(f"{API}/health").status_code for app in apps]
    assert statuses == [400, 400, 200]  # only the server that was given this name answers to it
