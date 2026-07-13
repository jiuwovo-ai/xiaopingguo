from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from email.utils import parseaddr
import re
from threading import Lock
from typing import Protocol

from flask import (
    Blueprint,
    Flask,
    copy_current_request_context,
    current_app,
    has_request_context,
    jsonify,
    request,
)

from mail_manager import db
from mail_manager.crypto import CredentialCipher
from mail_manager.graph import (
    GraphClient,
    InvalidGrant,
    UpstreamProtocolError,
    UpstreamRateLimited,
    UpstreamUnavailable,
)
from mail_manager.models import AccountSummary, MailManagerError, MailView


MAX_ACCOUNT_ID = (1 << 63) - 1
MAX_BATCH_SIZE = 20
MAX_MAIL_RESULTS = 100
MAX_KEYWORD_LENGTH = 128
RANDOM_CANDIDATE_LIMIT = 20
BOUND_MESSAGE_LIMIT = 100
_FOLDERS = frozenset({"inbox", "junkemail"})
_CODE_CONTEXTS = (
    "verification code",
    "security code",
    "one-time code",
    "one time code",
    "verify code",
    "验证码",
    "otp",
    "code",
)
_CODE_PATTERN = re.compile(r"(?<![A-Za-z0-9])([A-Za-z0-9]{4,8})(?![A-Za-z0-9])")
_CODE_STOPWORDS = frozenset(
    {"code", "security", "verify", "your", "login", "openai"}
)


class MailError(MailManagerError):
    """Base class for expected mail access failures."""


class InvalidMailPayload(MailError, ValueError):
    pass


class MailAccountNotFound(MailError, LookupError):
    pass


class TokenInvalid(MailError):
    pass


class VerificationCodeNotFound(MailError, LookupError):
    pass


class NoUnboundAccount(MailError, LookupError):
    pass


class MailRepository(Protocol):
    def refresh_credentials(
        self,
        account_id: int,
        graph: GraphClient,
        cipher: CredentialCipher,
        clock: Callable[[], datetime],
    ) -> str: ...

    def set_bound(self, account_id: int, bound: bool, now: datetime) -> bool: ...

    def random_unbound_candidates(self, limit: int) -> list[AccountSummary]: ...


class PostgresMailRepository:
    def __init__(self, connection: object | Callable[[], object] | None = None):
        self._connection_source = connection

    def _connection(self):
        source = self._connection_source
        if source is None:
            return db.get_db()
        return source() if callable(source) else source

    def refresh_credentials(
        self,
        account_id: int,
        graph: GraphClient,
        cipher: CredentialCipher,
        clock: Callable[[], datetime],
    ) -> str:
        _validate_account_id(account_id)
        invalid_grant = None
        access_token = None
        with db.transaction(self._connection()) as connection:
            connection.execute("SELECT pg_advisory_xact_lock(%s)", (account_id,))
            row = connection.execute(
                """
                SELECT client_id, refresh_token_ciphertext, token_valid
                FROM accounts
                WHERE id = %s
                FOR UPDATE
                """,
                (account_id,),
            ).fetchone()
            if row is None:
                raise MailAccountNotFound
            client_id, refresh_ciphertext, token_valid = row
            if not token_valid:
                raise TokenInvalid

            refresh_token = cipher.decrypt(refresh_ciphertext)
            try:
                access_token, new_refresh_token = graph.refresh(
                    client_id, refresh_token
                )
            except InvalidGrant as error:
                now = _as_utc(clock())
                connection.execute(
                    """
                    UPDATE accounts
                    SET token_valid = FALSE, updated_at = %s
                    WHERE id = %s
                    """,
                    (now, account_id),
                )
                invalid_grant = error
            else:
                now = _as_utc(clock())
                new_refresh_ciphertext = cipher.encrypt(new_refresh_token)
                connection.execute(
                    """
                    UPDATE accounts
                    SET refresh_token_ciphertext = %s,
                        token_valid = TRUE,
                        last_refresh_time = %s,
                        updated_at = %s
                    WHERE id = %s
                    """,
                    (new_refresh_ciphertext, now, now, account_id),
                )

        if invalid_grant is not None:
            raise invalid_grant
        if not isinstance(access_token, str) or not access_token:
            raise UpstreamProtocolError("Microsoft Graph omitted the access token")
        return access_token

    def set_bound(self, account_id: int, bound: bool, now: datetime) -> bool:
        _validate_account_id(account_id)
        now = _as_utc(now)
        with db.transaction(self._connection()) as connection:
            row = connection.execute(
                """
                UPDATE accounts
                SET bound = %s,
                    bound_at = %s,
                    updated_at = %s
                WHERE id = %s
                RETURNING id
                """,
                (bound, now if bound else None, now, account_id),
            ).fetchone()
        return row is not None

    def random_unbound_candidates(self, limit: int) -> list[AccountSummary]:
        if type(limit) is not int or not 1 <= limit <= RANDOM_CANDIDATE_LIMIT:
            raise ValueError("limit must be from 1 to 20")
        with db.transaction(self._connection()) as connection:
            rows = connection.execute(
                """
                SELECT id, email
                FROM accounts
                WHERE bound = FALSE AND token_valid = TRUE
                ORDER BY RANDOM()
                LIMIT %s
                """,
                (limit,),
            ).fetchall()
        return [AccountSummary(id=row[0], email=row[1]) for row in rows]


class TokenCoordinator:
    def __init__(self, repository, graph, cipher, clock=lambda: datetime.now(UTC)):
        self._repository = repository
        self._graph = graph
        self._cipher = cipher
        self._clock = clock
        self._locks_guard = Lock()
        self._account_locks: dict[int, Lock] = {}

    def access_token(self, account_id: int) -> str:
        _validate_account_id(account_id)
        with self._locks_guard:
            account_lock = self._account_locks.setdefault(account_id, Lock())
        with account_lock:
            return self._repository.refresh_credentials(
                account_id,
                self._graph,
                self._cipher,
                self._clock,
            )


class MailService:
    def __init__(self, repository, coordinator, graph, clock=lambda: datetime.now(UTC)):
        self._repository = repository
        self._coordinator = coordinator
        self._graph = graph
        self._clock = clock

    def list_mail(self, account_id: int, folder: str, limit: int):
        _validate_account_id(account_id)
        if folder not in _FOLDERS:
            raise InvalidMailPayload
        _validate_result_limit(limit)
        access_token = self._coordinator.access_token(account_id)
        raw_messages = self._graph.list_messages(access_token, folder, limit)
        return [_serialize_message(_normalize_message(item)) for item in raw_messages]

    def verify_code(
        self, account_id: int, keyword: str | None, max_results: int
    ) -> str:
        _validate_account_id(account_id)
        if keyword is not None and (
            not isinstance(keyword, str) or len(keyword) > MAX_KEYWORD_LENGTH
        ):
            raise InvalidMailPayload
        _validate_result_limit(max_results)
        messages = self.list_mail(account_id, "inbox", max_results)
        keyword_folded = keyword.casefold() if keyword else None
        for message in messages:
            searchable = "\n".join(
                (message["sender"], message["subject"], message["bodyPreview"])
            )
            if keyword_folded is not None and keyword_folded not in searchable.casefold():
                continue
            code = _extract_contextual_code(
                f"{message['subject']}\n{message['bodyPreview']}"
            )
            if code is not None:
                return code
        raise VerificationCodeNotFound

    def check_bound(self, account_id: int) -> bool:
        _validate_account_id(account_id)
        messages = self.list_mail(account_id, "inbox", BOUND_MESSAGE_LIMIT)
        bound = any(_is_openai_sender(message["sender"]) for message in messages)
        if not self._repository.set_bound(account_id, bound, _as_utc(self._clock())):
            raise MailAccountNotFound
        return bound

    def check_bound_batch(self, account_ids: Sequence[int]):
        ids = _validate_ids(account_ids)
        workers = min(4, len(ids))

        def check(account_id):
            return {"id": account_id, "bound": self.check_bound(account_id)}

        operations = []
        for account_id in ids:
            def operation(account_id=account_id):
                return check(account_id)

            if has_request_context():
                operation = copy_current_request_context(operation)
            operations.append(operation)

        with ThreadPoolExecutor(max_workers=workers) as executor:
            return list(executor.map(lambda operation: operation(), operations))

    def random_unbound(self):
        candidates = self._repository.random_unbound_candidates(
            RANDOM_CANDIDATE_LIMIT
        )
        for candidate in candidates:
            try:
                if self.check_bound(candidate.id):
                    return {"id": candidate.id, "email": candidate.email}
            except (InvalidGrant, TokenInvalid, MailAccountNotFound):
                continue
        raise NoUnboundAccount


blueprint = Blueprint("mail", __name__)


def _service() -> MailService:
    return current_app.extensions["mail_service"]


def _validate_account_id(account_id: int) -> None:
    if type(account_id) is not int or not 1 <= account_id <= MAX_ACCOUNT_ID:
        raise InvalidMailPayload


def _validate_result_limit(limit: int) -> None:
    if type(limit) is not int or not 1 <= limit <= MAX_MAIL_RESULTS:
        raise InvalidMailPayload


def _validate_ids(value: object) -> list[int]:
    if not isinstance(value, list) or not value or len(value) > MAX_BATCH_SIZE:
        raise InvalidMailPayload
    if any(type(account_id) is not int for account_id in value):
        raise InvalidMailPayload
    for account_id in value:
        _validate_account_id(account_id)
    if len(value) != len(set(value)):
        raise InvalidMailPayload
    return value


def _as_utc(value: datetime) -> datetime:
    if not isinstance(value, datetime):
        raise TypeError("clock must return datetime")
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _string_field(mapping: Mapping, name: str, default="") -> str:
    value = mapping.get(name, default)
    if not isinstance(value, str):
        raise UpstreamProtocolError("Microsoft Graph returned an invalid message")
    return value


def _sender_address(raw_message: Mapping) -> str:
    sender = raw_message.get("from")
    if sender is None:
        return ""
    if not isinstance(sender, Mapping):
        raise UpstreamProtocolError("Microsoft Graph returned an invalid sender")
    email_address = sender.get("emailAddress")
    if not isinstance(email_address, Mapping):
        raise UpstreamProtocolError("Microsoft Graph returned an invalid sender")
    raw_address = email_address.get("address", "")
    if not isinstance(raw_address, str):
        raise UpstreamProtocolError("Microsoft Graph returned an invalid sender")
    _, address = parseaddr(raw_address)
    return address


def _normalize_message(raw_message: object) -> MailView:
    if not isinstance(raw_message, Mapping):
        raise UpstreamProtocolError("Microsoft Graph returned an invalid message")
    body = raw_message.get("body")
    if not isinstance(body, Mapping):
        raise UpstreamProtocolError("Microsoft Graph returned an invalid message body")
    content_type = body.get("contentType")
    content = body.get("content")
    if (
        not isinstance(content_type, str)
        or content_type.casefold() not in {"html", "text"}
        or not isinstance(content, str)
    ):
        raise UpstreamProtocolError("Microsoft Graph returned an invalid message body")
    return MailView(
        id=_string_field(raw_message, "id"),
        subject=_string_field(raw_message, "subject"),
        sender=_sender_address(raw_message),
        date=_string_field(raw_message, "receivedDateTime"),
        body_preview=_string_field(raw_message, "bodyPreview"),
        html=content,
    )


def _serialize_message(message: MailView) -> dict[str, str]:
    return {
        "id": message.id,
        "subject": message.subject,
        "sender": message.sender,
        "date": message.date,
        "bodyPreview": message.body_preview,
        "html": message.html,
    }


def _extract_contextual_code(text: str) -> str | None:
    folded = text.casefold()
    for context in _CODE_CONTEXTS:
        start = 0
        while (context_index := folded.find(context, start)) >= 0:
            after = text[context_index + len(context) : context_index + len(context) + 40]
            after = re.sub(r"^[\s:;,#-]*(?:is\s+)?", "", after, flags=re.I)
            for match in _CODE_PATTERN.finditer(after):
                if match.group(1).casefold() not in _CODE_STOPWORDS:
                    return match.group(1)
            before = text[max(0, context_index - 24) : context_index]
            matches = [
                match
                for match in _CODE_PATTERN.finditer(before)
                if match.group(1).casefold() not in _CODE_STOPWORDS
            ]
            if matches:
                return matches[-1].group(1)
            start = context_index + len(context)
    return None


def _is_openai_sender(sender: str) -> bool:
    _, address = parseaddr(sender)
    if not address or "@" not in address:
        return False
    domain = address.rsplit("@", 1)[1].casefold()
    return domain == "openai.com" or domain.endswith(".openai.com")


def _invalid_response():
    return jsonify(error="invalid request"), 400


def _error_response(error):
    if isinstance(error, (MailAccountNotFound, VerificationCodeNotFound, NoUnboundAccount)):
        return jsonify(error="not found"), 404
    if isinstance(error, (InvalidGrant, TokenInvalid)):
        return jsonify(error="account token invalid"), 409
    if isinstance(error, UpstreamRateLimited):
        response = jsonify(error="upstream rate limited")
        response.status_code = 429
        if error.retry_after is not None:
            response.headers["Retry-After"] = str(error.retry_after)
        return response
    if isinstance(error, UpstreamUnavailable):
        return jsonify(error="upstream unavailable"), 503
    if isinstance(error, UpstreamProtocolError):
        return jsonify(error="invalid upstream response"), 502
    raise error


_EXPECTED_ERRORS = (
    MailAccountNotFound,
    TokenInvalid,
    VerificationCodeNotFound,
    NoUnboundAccount,
    InvalidGrant,
    UpstreamRateLimited,
    UpstreamUnavailable,
    UpstreamProtocolError,
)


@blueprint.post("/api/accounts/<int:account_id>/mail")
def list_mail(account_id: int):
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or set(payload) != {"folder", "limit"}:
        return _invalid_response()
    try:
        messages = _service().list_mail(
            account_id, payload["folder"], payload["limit"]
        )
    except InvalidMailPayload:
        return _invalid_response()
    except _EXPECTED_ERRORS as error:
        return _error_response(error)
    return jsonify(messages)


@blueprint.post("/api/accounts/<int:account_id>/verify-code")
def verify_code(account_id: int):
    payload = request.get_json(silent=True)
    if (
        not isinstance(payload, dict)
        or "maxResults" not in payload
        or not set(payload) <= {"keyword", "maxResults"}
    ):
        return _invalid_response()
    try:
        code = _service().verify_code(
            account_id, payload.get("keyword"), payload["maxResults"]
        )
    except InvalidMailPayload:
        return _invalid_response()
    except _EXPECTED_ERRORS as error:
        return _error_response(error)
    return jsonify(code=code)


@blueprint.post("/api/accounts/check-bound")
def check_bound():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or set(payload) != {"ids"}:
        return _invalid_response()
    try:
        results = _service().check_bound_batch(payload["ids"])
    except InvalidMailPayload:
        return _invalid_response()
    except _EXPECTED_ERRORS as error:
        return _error_response(error)
    return jsonify(results)


@blueprint.post("/api/accounts/random-unbound")
def random_unbound():
    payload = request.get_json(silent=True)
    if payload not in (None, {}) or (
        payload is None and request.content_length not in (None, 0)
    ):
        return _invalid_response()
    try:
        account = _service().random_unbound()
    except _EXPECTED_ERRORS as error:
        return _error_response(error)
    return jsonify(account)


def init_app(app: Flask) -> None:
    repository = app.config.get("MAIL_REPOSITORY")
    if repository is None:
        repository = PostgresMailRepository()
    graph = app.config.get("GRAPH_CLIENT")
    if graph is None:
        graph = GraphClient()
    cipher = app.config.get("CREDENTIAL_CIPHER")
    if cipher is None:
        cipher = CredentialCipher(app.config["CREDENTIALS_ENCRYPTION_KEY"])
    clock = app.config.get("MAIL_CLOCK", lambda: datetime.now(UTC))
    coordinator = TokenCoordinator(repository, graph, cipher, clock)
    app.extensions["mail_service"] = MailService(
        repository, coordinator, graph, clock
    )
    app.register_blueprint(blueprint)
