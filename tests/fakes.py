from datetime import timedelta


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
        self.locked_until_by_client = {}
        self.deleted_sessions = []

    def create_session(self, session_hash, csrf_hash, expires_at):
        self.sessions[session_hash] = (csrf_hash, expires_at)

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

    def find_lock(self, client_key, now):
        locked_until = self.locked_until_by_client.get(client_key)
        if locked_until is None or locked_until <= now:
            return None
        return locked_until

    def record_failure(self, client_key, now):
        if self.find_lock(client_key, now) is not None:
            return self.locked_until_by_client[client_key]
        self.failures[client_key] = self.failures.get(client_key, 0) + 1
        if self.failures[client_key] >= 5:
            self.locked_until_by_client[client_key] = now + timedelta(minutes=15)
            return self.locked_until_by_client[client_key]
        return None

    def clear_failures(self, client_key):
        self.failures.pop(client_key, None)
        self.locked_until_by_client.pop(client_key, None)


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
