from datetime import UTC, datetime, timedelta
import os
import uuid

from cryptography.fernet import Fernet
import psycopg
import pytest

from mail_manager import db
from mail_manager.accounts import AccountsService, PostgresAccountRepository
from mail_manager.auth import LoginOutcome, PostgresAuthRepository
from mail_manager.crypto import CredentialCipher


pytestmark = pytest.mark.postgres


@pytest.fixture
def database_url():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        pytest.skip("TEST_DATABASE_URL is not configured")
    return url


@pytest.fixture
def namespace(database_url):
    value = f"integration-{uuid.uuid4().hex}"
    yield value
    with psycopg.connect(database_url) as connection:
        connection.execute(
            "DELETE FROM accounts WHERE email_normalized LIKE %s",
            (f"{value}%",),
        )
        connection.execute(
            "DELETE FROM auth_sessions WHERE session_hash LIKE %s",
            (f"{value}%",),
        )
        connection.execute(
            "DELETE FROM login_failures WHERE client_key LIKE %s",
            (f"{value}%",),
        )


@pytest.fixture(autouse=True)
def initialized_database(database_url):
    with psycopg.connect(database_url) as connection:
        with db.transaction(connection):
            db.execute_schema(connection, db.read_schema())


def test_schema_can_be_applied_twice(database_url):
    with psycopg.connect(database_url) as connection:
        with db.transaction(connection):
            db.execute_schema(connection, db.read_schema())
            db.execute_schema(connection, db.read_schema())

        tables = connection.execute(
            """
            SELECT tablename
            FROM pg_tables
            WHERE schemaname = current_schema()
              AND tablename = ANY(%s)
            """,
            (["accounts", "auth_sessions", "login_failures"],),
        ).fetchall()

    assert {row[0] for row in tables} == {
        "accounts",
        "auth_sessions",
        "login_failures",
    }


def test_account_upsert_round_trips_encrypted_credentials(database_url, namespace):
    cipher = CredentialCipher(Fernet.generate_key().decode("ascii"))
    with psycopg.connect(database_url) as connection:
        repository = PostgresAccountRepository(connection)
        service = AccountsService(repository, cipher)
        email = f"{namespace}@example.test"

        assert service.import_accounts(
            {
                "accounts": [
                    {
                        "email": email,
                        "password": "first-password",
                        "clientId": "first-client",
                        "refreshToken": "first-refresh-token",
                    }
                ]
            },
            10,
        ) == 1
        account_id, password_ciphertext, refresh_ciphertext = connection.execute(
            """
            SELECT id, password_ciphertext, refresh_token_ciphertext
            FROM accounts
            WHERE email_normalized = %s
            """,
            (email,),
        ).fetchone()
        connection.execute(
            "UPDATE accounts SET bound = TRUE, token_valid = FALSE WHERE id = %s",
            (account_id,),
        )
        connection.commit()

        assert "first-password" not in password_ciphertext
        assert "first-refresh-token" not in refresh_ciphertext

        assert service.import_accounts(
            {
                "accounts": [
                    {
                        "email": email.upper(),
                        "password": "replacement-password",
                        "clientId": "replacement-client",
                        "refreshToken": "replacement-refresh-token",
                    }
                ]
            },
            10,
        ) == 1

        revealed = service.reveal(account_id)
        stored = repository.list_accounts()

    assert revealed.email == email.upper()
    assert revealed.password == "replacement-password"
    assert revealed.client_id == "replacement-client"
    assert revealed.refresh_token == "replacement-refresh-token"
    assert len(stored) >= 1
    account = next(item for item in stored if item.id == account_id)
    assert account.bound is True
    assert account.token_valid is True


def test_session_creation_lookup_and_revocation(database_url, namespace):
    now = datetime.now(UTC)
    session_hash = f"{namespace}-session"
    csrf_hash = "a" * 64
    with psycopg.connect(database_url) as connection:
        repository = PostgresAuthRepository(connection)

        decision = repository.attempt_login(
            f"{namespace}-client",
            now,
            True,
            session_hash,
            csrf_hash,
            now + timedelta(hours=1),
        )
        session = repository.find_session(session_hash, now)
        repository.delete_session(session_hash)

        assert repository.find_session(session_hash, now) is None

    assert decision.outcome is LoginOutcome.AUTHENTICATED
    assert session is not None
    assert session.csrf_hash == csrf_hash


def test_fifth_login_failure_locks_client_in_one_repository(database_url, namespace):
    now = datetime.now(UTC)
    client_key = f"{namespace}-client"
    with psycopg.connect(database_url) as connection:
        repository = PostgresAuthRepository(connection)
        decisions = [
            repository.attempt_login(
                client_key,
                now + timedelta(seconds=attempt),
                False,
                f"{namespace}-unused-session-{attempt}",
                "b" * 64,
                now + timedelta(hours=1),
            )
            for attempt in range(5)
        ]
        failure_count, locked_until = connection.execute(
            """
            SELECT failure_count, locked_until
            FROM login_failures
            WHERE client_key = %s
            """,
            (client_key,),
        ).fetchone()

    assert [decision.outcome for decision in decisions[:4]] == [
        LoginOutcome.INVALID
    ] * 4
    assert decisions[4].outcome is LoginOutcome.LOCKED
    assert failure_count == 5
    assert locked_until is not None


def test_advisory_transaction_locks_serialize_only_matching_keys(
    database_url, namespace
):
    first = psycopg.connect(database_url)
    second = psycopg.connect(database_url)
    try:
        first.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
            (f"{namespace}-same",),
        )

        same_key_available = second.execute(
            "SELECT pg_try_advisory_xact_lock(hashtextextended(%s, 0))",
            (f"{namespace}-same",),
        ).fetchone()[0]
        different_key_available = second.execute(
            "SELECT pg_try_advisory_xact_lock(hashtextextended(%s, 0))",
            (f"{namespace}-different",),
        ).fetchone()[0]
        second.rollback()

        assert same_key_available is False
        assert different_key_available is True

        first.rollback()
        released_key_available = second.execute(
            "SELECT pg_try_advisory_xact_lock(hashtextextended(%s, 0))",
            (f"{namespace}-same",),
        ).fetchone()[0]
        second.rollback()

        assert released_key_available is True
    finally:
        first.close()
        second.close()


def test_transaction_rolls_back_all_writes(database_url, namespace):
    email = f"{namespace}@example.test"
    with psycopg.connect(database_url) as connection:
        with pytest.raises(RuntimeError, match="force rollback"):
            with db.transaction(connection):
                connection.execute(
                    """
                    INSERT INTO accounts (
                        email, email_normalized, password_ciphertext,
                        client_id, refresh_token_ciphertext
                    )
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (email, email, "ciphertext", "client", "refresh-ciphertext"),
                )
                raise RuntimeError("force rollback")

        count = connection.execute(
            "SELECT COUNT(*) FROM accounts WHERE email_normalized = %s",
            (email,),
        ).fetchone()[0]

    assert count == 0
