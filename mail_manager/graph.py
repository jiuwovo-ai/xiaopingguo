from collections.abc import Mapping
from urllib.parse import urlsplit

import requests

from mail_manager.models import MailManagerError


TOKEN_URL = "https://login.microsoftonline.com/consumers/oauth2/v2.0/token"
GRAPH_BASE = "https://graph.microsoft.com/v1.0"
OAUTH_SCOPE = "offline_access openid profile Mail.Read"
MAX_RETRY_AFTER_SECONDS = 3600


class GraphClientError(MailManagerError):
    """Base class for sanitized Microsoft Graph failures."""


class InvalidGrant(GraphClientError):
    pass


class UpstreamRateLimited(GraphClientError):
    def __init__(self, retry_after=None):
        self.retry_after = retry_after
        super().__init__("Microsoft Graph rate limited the request")


class UpstreamUnavailable(GraphClientError):
    pass


class UpstreamProtocolError(GraphClientError):
    pass


def _retry_after_seconds(value):
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or not value.isascii() or not value.isdigit():
        return None
    significant_digits = value.lstrip("0") or "0"
    if len(significant_digits) > len(str(MAX_RETRY_AFTER_SECONDS)):
        return MAX_RETRY_AFTER_SECONDS
    return min(int(significant_digits), MAX_RETRY_AFTER_SECONDS)


def _json_mapping(response):
    try:
        payload = response.json()
    except (TypeError, ValueError):
        raise UpstreamProtocolError("Microsoft Graph returned invalid JSON") from None
    if not isinstance(payload, Mapping):
        raise UpstreamProtocolError(
            "Microsoft Graph returned an invalid response"
        ) from None
    return payload


def _raise_for_upstream_status(response):
    if response.status_code == 429:
        raise UpstreamRateLimited(
            _retry_after_seconds(response.headers.get("Retry-After"))
        ) from None
    if 500 <= response.status_code < 600:
        raise UpstreamUnavailable("Microsoft Graph is unavailable") from None
    if 400 <= response.status_code < 500:
        payload = _json_mapping(response)
        if payload.get("error") == "invalid_grant":
            raise InvalidGrant("Microsoft refresh token is invalid") from None
        raise UpstreamProtocolError("Microsoft Graph rejected the request") from None
    if not 200 <= response.status_code < 300:
        raise UpstreamProtocolError(
            "Microsoft Graph returned an unexpected status"
        ) from None


class GraphClient:
    def __init__(self, session=None, timeout=(5, 15)):
        self.session = session if session is not None else requests.Session()
        self.timeout = timeout

    def refresh(self, client_id, refresh_token):
        client_id = self._require_secret(client_id, "client_id")
        refresh_token = self._require_secret(refresh_token, "refresh_token")
        try:
            response = self.session.post(
                TOKEN_URL,
                data={
                    "client_id": client_id,
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                    "scope": OAUTH_SCOPE,
                },
                timeout=self.timeout,
                allow_redirects=False,
            )
        except requests.RequestException:
            raise UpstreamUnavailable("Microsoft Graph is unavailable") from None

        _raise_for_upstream_status(response)
        payload = _json_mapping(response)
        access_token = payload.get("access_token")
        if not isinstance(access_token, str) or not access_token.strip():
            raise UpstreamProtocolError(
                "Microsoft Graph omitted the access token"
            ) from None
        access_token = access_token.strip()
        new_refresh_token = payload.get("refresh_token")
        if not isinstance(new_refresh_token, str) or not new_refresh_token.strip():
            new_refresh_token = refresh_token
        else:
            new_refresh_token = new_refresh_token.strip()
        return access_token, new_refresh_token

    def list_messages(self, access_token, folder, limit):
        access_token = self._require_secret(access_token, "access_token")
        if folder not in {"inbox", "junkemail"}:
            raise ValueError("folder must be inbox or junkemail")
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= 100
        ):
            raise ValueError("limit must be an integer from 1 to 100")

        url = f"{GRAPH_BASE}/me/mailFolders/{folder}/messages"
        params = {
            "$top": min(50, limit),
            "$orderby": "receivedDateTime desc",
            "$select": "id,subject,from,receivedDateTime,body,bodyPreview",
        }
        messages = []
        seen_urls = {url}
        page_count = 0
        while page_count < limit:
            page_count += 1
            try:
                response = self.session.get(
                    url,
                    headers={"Authorization": f"Bearer {access_token}"},
                    params=params,
                    timeout=self.timeout,
                    allow_redirects=False,
                )
            except requests.RequestException:
                raise UpstreamUnavailable("Microsoft Graph is unavailable") from None

            _raise_for_upstream_status(response)
            payload = _json_mapping(response)
            page_messages = payload.get("value")
            if not isinstance(page_messages, list):
                raise UpstreamProtocolError(
                    "Microsoft Graph returned an invalid message page"
                ) from None
            if not page_messages:
                return messages

            previous_count = len(messages)
            remaining = limit - len(messages)
            messages.extend(page_messages[:remaining])
            if len(messages) >= limit:
                return messages
            if len(messages) == previous_count:
                return messages

            next_link = payload.get("@odata.nextLink")
            if next_link is None:
                return messages
            trusted_next_link = _trusted_next_link(next_link)
            if trusted_next_link in seen_urls:
                raise UpstreamProtocolError(
                    "Microsoft Graph returned a repeated next link"
                ) from None
            seen_urls.add(trusted_next_link)
            url = trusted_next_link
            params = None
        return messages

    @staticmethod
    def _require_secret(value, field_name):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field_name} must be a non-empty string")
        return value.strip()


def _trusted_next_link(value):
    if (
        not isinstance(value, str)
        or value != value.strip()
        or "#" in value
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise UpstreamProtocolError("Microsoft Graph returned an unsafe next link")
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except (UnicodeError, ValueError):
        raise UpstreamProtocolError(
            "Microsoft Graph returned an unsafe next link"
        ) from None
    if (
        parsed.scheme != "https"
        or hostname != "graph.microsoft.com"
        or port not in {None, 443}
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or not parsed.path.startswith("/v1.0/")
    ):
        raise UpstreamProtocolError(
            "Microsoft Graph returned an unsafe next link"
        ) from None
    return value
