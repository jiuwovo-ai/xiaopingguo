from datetime import timedelta
from threading import Lock


class MutableClock:
    def __init__(self, current):
        self.current = current

    def __call__(self):
        return self.current

    def advance(self, **kwargs):
        self.current += timedelta(**kwargs)


class FakeAuthRepository:
    def __init__(self):
        self.sessions = {}
        self.failures = {}
        self.failure_updated_at = {}
        self.locked_until_by_client = {}
        self.deleted_sessions = []
        self.decision_hook = None
        self._client_locks = {}
        self._locks_guard = Lock()
        self._state_guard = Lock()

    def _client_lock(self, client_key):
        with self._locks_guard:
            return self._client_locks.setdefault(client_key, Lock())

    def _prune_failures(self, now):
        cutoff = now - timedelta(minutes=15)
        for client_key, updated_at in tuple(self.failure_updated_at.items()):
            locked_until = self.locked_until_by_client.get(client_key)
            if updated_at < cutoff and (
                locked_until is None or locked_until <= now
            ):
                self.failures.pop(client_key, None)
                self.failure_updated_at.pop(client_key, None)
                self.locked_until_by_client.pop(client_key, None)

    def attempt_login(
        self,
        client_key,
        now,
        password_valid,
        session_hash,
        csrf_hash,
        expires_at,
    ):
        from mail_manager.auth import LoginDecision, LoginOutcome

        with self._client_lock(client_key):
            with self._state_guard:
                self._prune_failures(now)
                locked_until = self.locked_until_by_client.get(client_key)
                if locked_until is not None and locked_until > now:
                    decision = LoginDecision(LoginOutcome.LOCKED, locked_until)
                elif not password_valid:
                    failure_count = self.failures.get(client_key, 0) + 1
                    self.failures[client_key] = failure_count
                    self.failure_updated_at[client_key] = now
                    if failure_count >= 5:
                        locked_until = now + timedelta(minutes=15)
                        self.locked_until_by_client[client_key] = locked_until
                        decision = LoginDecision(LoginOutcome.LOCKED, locked_until)
                    else:
                        self.locked_until_by_client.pop(client_key, None)
                        decision = LoginDecision(LoginOutcome.INVALID)
                else:
                    self.failures.pop(client_key, None)
                    self.failure_updated_at.pop(client_key, None)
                    self.locked_until_by_client.pop(client_key, None)
                    self.sessions[session_hash] = (csrf_hash, expires_at)
                    decision = LoginDecision(LoginOutcome.AUTHENTICATED)

            hook = self.decision_hook
            if hook is not None:
                hook(client_key, decision)
            return decision

    def find_session(self, session_hash, now):
        stored = self.sessions.get(session_hash)
        if stored is None:
            return None
        csrf_hash, expires_at = stored
        if expires_at <= now:
            self.delete_session(session_hash)
            return None

        from mail_manager.auth import AuthSession

        return AuthSession(
            session_hash=session_hash,
            csrf_hash=csrf_hash,
            expires_at=expires_at,
        )

    def delete_session(self, session_hash):
        self.deleted_sessions.append(session_hash)
        self.sessions.pop(session_hash, None)

class ScriptedResult:
    def __init__(self, connection):
        self.connection = connection

    def fetchone(self):
        return self.connection.rows.pop(0) if self.connection.rows else None


class RecordingConnection:
    def __init__(self, rows=()):
        self.rows = list(rows)
        self.executed = []
        self.commits = 0
        self.rollbacks = 0

    def execute(self, statement, parameters=None):
        self.executed.append((statement, parameters))
        return ScriptedResult(self)

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1
