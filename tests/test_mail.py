from datetime import UTC, datetime
from threading import Barrier, Lock
import time

import pytest
from flask import current_app

from mail_manager import create_app, graph
from mail_manager.config import Settings
from mail_manager.mail import (
    MailAccountNotFound,
    MailService,
    PostgresMailRepository,
    TokenCoordinator,
    TokenInvalid,
)
from tests.fakes import (
    FakeAuthRepository,
    FakeCredentialCipher,
    FakeGraphClient,
    FakeMailRepository,
    FakeStoredAccount,
    MutableClock,
    RecordingConnection,
)


VALID_MAPPING = {
    "DATABASE_URL": "postgresql://mail:secret@db.example.test/mail_manager",
    "ACCESS_PASSWORD": "correct-horse-battery-staple",
    "SESSION_SECRET": "s" * 32,
    "CREDENTIALS_ENCRYPTION_KEY": "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
    "PUBLIC_ORIGIN": "https://mail.example.test",
}
NOW = datetime(2026, 7, 13, 8, 0, tzinfo=UTC)


class EventConnection(RecordingConnection):
    def __init__(self, rows, events):
        super().__init__(rows=rows)
        self.events = events

    def execute(self, statement, parameters=None):
        self.events.append(("sql", " ".join(statement.split()), parameters))
        return super().execute(statement, parameters)

    def commit(self):
        self.events.append(("commit",))
        super().commit()

    def rollback(self):
        self.events.append(("rollback",))
        super().rollback()


def _stored(account_id=1, **overrides):
    values = {
        "id": account_id,
        "email": f"person-{account_id}@example.test",
        "email_normalized": f"person-{account_id}@example.test",
        "password_ciphertext": "password-ciphertext",
        "client_id": f"client-{account_id}",
        "refresh_token_ciphertext": f"refresh-ciphertext-{account_id}",
    }
    values.update(overrides)
    return FakeStoredAccount(**values)


def _cipher(*account_ids):
    cipher = FakeCredentialCipher()
    for account_id in account_ids:
        cipher.add(f"refresh-ciphertext-{account_id}", f"refresh-{account_id}")
    return cipher


def _login_headers(client):
    response = client.post(
        "/api/login", json={"password": VALID_MAPPING["ACCESS_PASSWORD"]}
    )
    return {
        "Origin": VALID_MAPPING["PUBLIC_ORIGIN"],
        "X-CSRF-Token": response.get_json()["csrfToken"],
    }


def _app(repository, cipher, graph_client):
    return create_app(
        {
            "TESTING": True,
            "AUTH_REPOSITORY": FakeAuthRepository(),
            "AUTH_CLOCK": MutableClock(NOW),
            "ACCOUNT_REPOSITORY": repository,
            "MAIL_REPOSITORY": repository,
            "CREDENTIAL_CIPHER": cipher,
            "MAIL_CLOCK": MutableClock(NOW),
            "GRAPH_CLIENT": graph_client,
        },
        settings=Settings.from_mapping(VALID_MAPPING),
    )


def test_postgres_refresh_locks_then_rotates_and_commits_before_returning_access():
    events = []
    connection = EventConnection(
        [("client-1", "refresh-ciphertext-1", True)], events
    )
    cipher = _cipher(1)
    graph_client = FakeGraphClient()
    graph_client.refresh_hook = lambda *_: events.append(("refresh",))
    original_encrypt = cipher.encrypt

    def encrypt(value):
        events.append(("encrypt", value))
        return original_encrypt(value)

    cipher.encrypt = encrypt

    access_token = PostgresMailRepository(connection).refresh_credentials(
        1, graph_client, cipher, lambda: NOW
    )

    assert access_token == "access-client-1"
    assert "pg_advisory_xact_lock" in connection.executed[0][0]
    assert connection.executed[0][1] == (1,)
    assert "FOR UPDATE" in connection.executed[1][0]
    assert connection.executed[1][1] == (1,)
    assert "UPDATE accounts" in connection.executed[2][0]
    assert connection.executed[2][1] == (
        "opaque-ciphertext-1",
        NOW,
        NOW,
        1,
    )
    assert events.index(("refresh",)) < events.index(("encrypt", "rotated-refresh-1"))
    assert events[-1] == ("commit",)
    assert connection.commits == 1
    assert connection.rollbacks == 0


def test_invalid_grant_marks_token_invalid_and_commits_before_reraising():
    connection = RecordingConnection(
        rows=[("client-1", "refresh-ciphertext-1", True)]
    )
    graph_client = FakeGraphClient()
    graph_client.refresh_error = graph.InvalidGrant("sanitized")

    with pytest.raises(graph.InvalidGrant):
        PostgresMailRepository(connection).refresh_credentials(
            1, graph_client, _cipher(1), lambda: NOW
        )

    assert len(connection.executed) == 3
    assert "token_valid = FALSE" in connection.executed[2][0]
    assert connection.executed[2][1] == (NOW, 1)
    assert connection.commits == 1
    assert connection.rollbacks == 0


@pytest.mark.parametrize(
    "error",
    [
        graph.UpstreamRateLimited(17),
        graph.UpstreamUnavailable("sanitized"),
        graph.UpstreamProtocolError("sanitized"),
    ],
)
def test_other_refresh_failures_roll_back_without_changing_token(error):
    connection = RecordingConnection(
        rows=[("client-1", "refresh-ciphertext-1", True)]
    )
    graph_client = FakeGraphClient()
    graph_client.refresh_error = error

    with pytest.raises(type(error)):
        PostgresMailRepository(connection).refresh_credentials(
            1, graph_client, _cipher(1), lambda: NOW
        )

    assert len(connection.executed) == 2
    assert connection.commits == 0
    assert connection.rollbacks == 1


def test_missing_and_known_invalid_tokens_do_not_reach_graph():
    graph_client = FakeGraphClient()
    cipher = FakeCredentialCipher()

    with pytest.raises(MailAccountNotFound):
        PostgresMailRepository(RecordingConnection()).refresh_credentials(
            1, graph_client, cipher, lambda: NOW
        )
    with pytest.raises(TokenInvalid):
        PostgresMailRepository(
            RecordingConnection(rows=[("client-1", "secret", False)])
        ).refresh_credentials(1, graph_client, cipher, lambda: NOW)

    assert graph_client.events == []
    assert cipher.decrypt_calls == []


def test_service_persists_rotation_before_list_and_keeps_it_if_list_fails():
    events = []
    repository = FakeMailRepository([_stored()])
    graph_client = FakeGraphClient()
    graph_client.list_error = graph.UpstreamUnavailable("sanitized")
    original_refresh = repository.refresh_credentials

    def refresh(*args):
        result = original_refresh(*args)
        events.append("persist")
        return result

    repository.refresh_credentials = refresh
    graph_client.list_hook = lambda *_: events.append("list")
    service = MailService(
        repository,
        TokenCoordinator(repository, graph_client, _cipher(1), lambda: NOW),
        graph_client,
        lambda: NOW,
    )

    with pytest.raises(graph.UpstreamUnavailable):
        service.list_mail(1, "inbox", 10)

    assert events == ["persist", "list"]
    assert repository.accounts[1].refresh_token_ciphertext == "opaque-ciphertext-1"


def test_token_coordinator_serializes_same_id_but_allows_different_ids():
    accounts = [_stored(1), _stored(2)]
    repository = FakeMailRepository(accounts)
    graph_client = FakeGraphClient()
    cipher = _cipher(1, 2)
    coordinator = TokenCoordinator(repository, graph_client, cipher, lambda: NOW)
    state_lock = Lock()
    active = set()
    overlap = []

    def refresh_hook(client_id, _refresh):
        with state_lock:
            overlap.append((client_id, tuple(active)))
            active.add(client_id)
        time.sleep(0.03)
        with state_lock:
            active.remove(client_id)

    graph_client.refresh_hook = refresh_hook

    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=3) as executor:
        list(executor.map(coordinator.access_token, [1, 1]))
    assert all(not active_ids for _, active_ids in overlap)

    overlap.clear()
    barrier = Barrier(2)
    graph_client.refresh_hook = lambda *_: barrier.wait(timeout=1)
    with ThreadPoolExecutor(max_workers=2) as executor:
        list(executor.map(coordinator.access_token, [1, 2]))


def test_mail_mapping_validates_body_and_returns_only_public_fields():
    graph_client = FakeGraphClient(
        [
            {
                "id": "message-1",
                "subject": "Security code",
                "from": {"emailAddress": {"address": "sender@example.test"}},
                "receivedDateTime": "2026-07-13T07:00:00Z",
                "bodyPreview": "Use code 123456",
                "body": {"contentType": "html", "content": "<b>123456</b>"},
                "access_token": "must-not-leak",
            }
        ]
    )
    repository = FakeMailRepository([_stored()])
    service = MailService(
        repository,
        TokenCoordinator(repository, graph_client, _cipher(1), lambda: NOW),
        graph_client,
        lambda: NOW,
    )

    result = service.list_mail(1, "inbox", 10)

    assert result == [
        {
            "id": "message-1",
            "subject": "Security code",
            "sender": "sender@example.test",
            "date": "2026-07-13T07:00:00Z",
            "bodyPreview": "Use code 123456",
            "html": "<b>123456</b>",
        }
    ]
    graph_client.messages[0]["body"]["content"] = 123456
    with pytest.raises(graph.UpstreamProtocolError):
        service.list_mail(1, "inbox", 10)


@pytest.mark.parametrize(
    ("subject", "preview", "keyword", "expected"),
    [
        ("Your verification code is A1B2C3", "", None, "A1B2C3"),
        ("Login", "OpenAI code: 654321", "openai", "654321"),
        ("Receipt 654321", "Order shipped", None, None),
        ("Security code", "Code 123", None, None),
    ],
)
def test_verification_code_requires_context_and_keyword_filter(
    subject, preview, keyword, expected
):
    graph_client = FakeGraphClient(
        [
            {
                "id": "m",
                "subject": subject,
                "from": {"emailAddress": {"address": "noreply@openai.com"}},
                "receivedDateTime": "2026-07-13T07:00:00Z",
                "bodyPreview": preview,
                "body": {"contentType": "text", "content": preview},
            }
        ]
    )
    repository = FakeMailRepository([_stored()])
    service = MailService(
        repository,
        TokenCoordinator(repository, graph_client, _cipher(1), lambda: NOW),
        graph_client,
        lambda: NOW,
    )

    if expected is None:
        from mail_manager.mail import VerificationCodeNotFound

        with pytest.raises(VerificationCodeNotFound):
            service.verify_code(1, keyword, 10)
    else:
        assert service.verify_code(1, keyword, 10) == expected


@pytest.mark.parametrize(
    ("address", "bound"),
    [
        ("noreply@openai.com", True),
        ("noreply@mail.openai.com", True),
        ("noreply@openai.com.evil.test", False),
        ("noreply@notopenai.com", False),
    ],
)
def test_binding_uses_parsed_sender_domain_not_subject(address, bound):
    graph_client = FakeGraphClient(
        [
            {
                "id": "m",
                "subject": "Official OpenAI account binding",
                "from": {"emailAddress": {"address": address}},
                "receivedDateTime": "2026-07-13T07:00:00Z",
                "bodyPreview": "",
                "body": {"contentType": "text", "content": ""},
            }
        ]
    )
    repository = FakeMailRepository([_stored(bound=True)])
    service = MailService(
        repository,
        TokenCoordinator(repository, graph_client, _cipher(1), lambda: NOW),
        graph_client,
        lambda: NOW,
    )

    assert service.check_bound(1) is bound
    assert repository.accounts[1].bound is bound
    assert graph_client.events[-1][-1] == 100


def test_upstream_failure_does_not_clear_existing_bound_state():
    graph_client = FakeGraphClient()
    graph_client.list_error = graph.UpstreamUnavailable("sanitized")
    repository = FakeMailRepository([_stored(bound=True, bound_at=NOW)])
    service = MailService(
        repository,
        TokenCoordinator(repository, graph_client, _cipher(1), lambda: NOW),
        graph_client,
        lambda: NOW,
    )

    with pytest.raises(graph.UpstreamUnavailable):
        service.check_bound(1)

    assert repository.accounts[1].bound is True
    assert not any(event[0] == "bound" for event in repository.events)


def test_batch_results_follow_input_order_and_use_at_most_four_workers():
    accounts = [_stored(index) for index in range(1, 7)]
    repository = FakeMailRepository(accounts)
    graph_client = FakeGraphClient()
    counter_lock = Lock()
    active = 0
    maximum_active = 0

    def list_hook(*_):
        nonlocal active, maximum_active
        with counter_lock:
            active += 1
            maximum_active = max(maximum_active, active)
        time.sleep(0.02)
        with counter_lock:
            active -= 1

    graph_client.list_hook = list_hook
    service = MailService(
        repository,
        TokenCoordinator(repository, graph_client, _cipher(*range(1, 7)), lambda: NOW),
        graph_client,
        lambda: NOW,
    )

    results = service.check_bound_batch([6, 2, 5, 1, 4, 3])

    assert results == [
        {"id": account_id, "bound": False}
        for account_id in [6, 2, 5, 1, 4, 3]
    ]
    assert maximum_active == 4


def test_random_unbound_uses_twenty_safe_candidates_and_returns_metadata_only():
    accounts = [_stored(1, bound=True), _stored(2, token_valid=False), _stored(3)]
    repository = FakeMailRepository(accounts)
    graph_client = FakeGraphClient(
        [
            {
                "id": "m",
                "subject": "",
                "from": {"emailAddress": {"address": "hello@openai.com"}},
                "receivedDateTime": "2026-07-13T07:00:00Z",
                "bodyPreview": "",
                "body": {"contentType": "text", "content": ""},
            }
        ]
    )
    service = MailService(
        repository,
        TokenCoordinator(repository, graph_client, _cipher(3), lambda: NOW),
        graph_client,
        lambda: NOW,
    )

    assert service.random_unbound() == {"id": 3, "email": "person-3@example.test"}
    assert repository.candidate_limit == 20


@pytest.mark.parametrize(
    ("error", "status", "retry_after"),
    [
        (graph.InvalidGrant("refresh-secret"), 409, None),
        (graph.UpstreamProtocolError("access-secret"), 502, None),
        (graph.UpstreamUnavailable("access-secret"), 503, None),
        (graph.UpstreamRateLimited(19), 429, "19"),
    ],
)
def test_mail_api_maps_sanitized_upstream_failures(error, status, retry_after):
    repository = FakeMailRepository([_stored()])
    graph_client = FakeGraphClient()
    graph_client.refresh_error = error
    client = _app(repository, _cipher(1), graph_client).test_client()
    headers = _login_headers(client)

    response = client.post(
        "/api/accounts/1/mail",
        json={"folder": "inbox", "limit": 10},
        headers=headers,
    )

    assert response.status_code == status
    assert set(response.get_json()) == {"error"}
    assert "secret" not in response.get_data(as_text=True)
    assert response.headers.get("Retry-After") == retry_after


def test_mail_api_accepts_ids_only_and_validates_all_payload_bounds():
    repository = FakeMailRepository([_stored()])
    client = _app(repository, _cipher(1), FakeGraphClient()).test_client()
    headers = _login_headers(client)

    invalid_requests = [
        ("/api/accounts/1/mail", {"folder": "inbox", "limit": 0}),
        ("/api/accounts/1/mail", {"folder": "sent", "limit": 10}),
        ("/api/accounts/1/mail", {"folder": "inbox", "limit": 10, "token": "x"}),
        ("/api/accounts/1/verify-code", {"keyword": "x" * 129, "maxResults": 10}),
        ("/api/accounts/check-bound", {"ids": [1, 1]}),
        ("/api/accounts/check-bound", {"ids": list(range(1, 22))}),
        ("/api/accounts/random-unbound", {"accessToken": "secret"}),
    ]
    for path, payload in invalid_requests:
        response = client.post(path, json=payload, headers=headers)
        assert response.status_code == 400
        assert response.get_json() == {"error": "invalid request"}


def test_mail_api_endpoints_return_public_shapes_and_preserve_batch_order():
    repository = FakeMailRepository([_stored(1), _stored(2)])
    graph_client = FakeGraphClient(
        [
            {
                "id": "m",
                "subject": "Verification code: ABC123",
                "from": {"emailAddress": {"address": "hello@openai.com"}},
                "receivedDateTime": "2026-07-13T07:00:00Z",
                "bodyPreview": "",
                "body": {"contentType": "html", "content": "<b>ABC123</b>"},
            }
        ]
    )
    client = _app(repository, _cipher(1, 2), graph_client).test_client()
    headers = _login_headers(client)

    mail_response = client.post(
        "/api/accounts/1/mail",
        json={"folder": "inbox", "limit": 10},
        headers=headers,
    )
    code_response = client.post(
        "/api/accounts/1/verify-code",
        json={"maxResults": 10},
        headers=headers,
    )
    batch_response = client.post(
        "/api/accounts/check-bound", json={"ids": [2, 1]}, headers=headers
    )

    assert set(mail_response.get_json()[0]) == {
        "id",
        "subject",
        "sender",
        "date",
        "bodyPreview",
        "html",
    }
    assert code_response.get_json() == {"code": "ABC123"}
    assert [item["id"] for item in batch_response.get_json()] == [2, 1]


def test_batch_workers_receive_independent_flask_contexts():
    class ContextCheckingRepository(FakeMailRepository):
        def refresh_credentials(self, account_id, graph_client, cipher, clock):
            assert current_app.name == "mail_manager"
            return super().refresh_credentials(
                account_id, graph_client, cipher, clock
            )

    repository = ContextCheckingRepository([_stored(1), _stored(2)])
    client = _app(repository, _cipher(1, 2), FakeGraphClient()).test_client()
    headers = _login_headers(client)

    response = client.post(
        "/api/accounts/check-bound", json={"ids": [1, 2]}, headers=headers
    )

    assert response.status_code == 200
