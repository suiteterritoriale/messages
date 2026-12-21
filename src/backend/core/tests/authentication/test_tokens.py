"""Refresh of the OIDC access token of the session."""
# pylint: disable=unused-argument

import json
import time
from unittest.mock import MagicMock

from django.contrib.sessions.middleware import SessionMiddleware
from django.core.cache import cache
from django.test import RequestFactory
from django.urls import reverse

import pytest
import responses
from cryptography.fernet import Fernet
from lasuite.oidc_login.backends import (
    get_cipher_suite,
    get_oidc_refresh_token,
    store_oidc_refresh_token,
)
from rest_framework.test import APIClient

from core import factories
from core.authentication import tokens
from core.authentication.tokens import RefreshOIDCAccessToken, get_fresh_access_token

pytestmark = pytest.mark.django_db

TOKEN_ENDPOINT = "https://oidc.test/token"
REFRESHED = {
    "access_token": "new-access-token",
    "refresh_token": "new-refresh-token",
    "expires_in": 300,
}


@pytest.fixture(name="oidc_settings")
def fixture_oidc_settings(settings):
    """Tokens kept in the session, refreshed at the token endpoint."""
    settings.OIDC_OP_TOKEN_ENDPOINT = TOKEN_ENDPOINT
    settings.OIDC_OP_AUTHORIZATION_ENDPOINT = "https://oidc.test/authorize"
    settings.OIDC_RP_CLIENT_ID = "messages"
    settings.OIDC_RP_CLIENT_SECRET = "secret"
    settings.OIDC_STORE_ACCESS_TOKEN = True
    settings.OIDC_STORE_ID_TOKEN = True
    settings.OIDC_STORE_REFRESH_TOKEN = True
    settings.OIDC_STORE_REFRESH_TOKEN_KEY = Fernet.generate_key()
    get_cipher_suite.cache_clear()
    yield settings
    get_cipher_suite.cache_clear()


def _request(expired=True, refresh_token="refresh-token"):
    """A request of a logged in user, whose stored session holds their tokens."""
    request = RequestFactory().get("/api/v1.0/address-book/search/")
    request.user = factories.UserFactory()
    SessionMiddleware(MagicMock()).process_request(request)
    request.session["oidc_access_token"] = "old-access-token"
    request.session["oidc_id_token"] = "id-token"
    if refresh_token:
        store_oidc_refresh_token(request.session, refresh_token)
    request.session["oidc_id_token_expiration"] = time.time() + (
        -100 if expired else 300
    )
    request.session.save()
    return request


def _stored(request):
    """The session of *request*, as another request would load it."""
    return type(request.session)(request.session.session_key)


def _same_session(request):
    """Another request of the same user, its session loaded already."""
    other = RequestFactory().get("/api/v1.0/third-party/drive/")
    other.user = request.user
    other.session = _stored(request)
    other.session.keys()
    return other


@responses.activate
def test_refresh_keeps_the_id_token(oidc_settings):
    """The logout needs the ID token, which django-lasuite drops on refresh."""
    responses.post(TOKEN_ENDPOINT, json=REFRESHED)
    request = _request()

    assert RefreshOIDCAccessToken(MagicMock()).process_request(request) is None

    assert request.session["oidc_access_token"] == "new-access-token"
    assert get_oidc_refresh_token(request.session) == "new-refresh-token"
    assert request.session["oidc_id_token"] == "id-token"


@responses.activate
def test_fresh_token_not_expired(oidc_settings):
    """A token the session still trusts is used as it is."""
    request = _request(expired=False)

    assert get_fresh_access_token(request) == "old-access-token"
    assert not responses.calls


@responses.activate
def test_fresh_token_refreshed(oidc_settings):
    """An expired token is refreshed, the ID token kept."""
    responses.post(TOKEN_ENDPOINT, json=REFRESHED)
    request = _request()

    assert get_fresh_access_token(request) == "new-access-token"
    assert request.session["oidc_id_token"] == "id-token"


@responses.activate
def test_fresh_token_without_refresh_token(oidc_settings):
    """Without a refresh token, nothing is asked, nothing is stored."""
    request = _request(refresh_token=None)

    assert get_fresh_access_token(request) is None
    assert not responses.calls
    assert "oidc_states" not in request.session


@responses.activate
def test_fresh_token_refresh_refused(oidc_settings):
    """A refused refresh gives no token, instead of a 401 logging out."""
    responses.post(TOKEN_ENDPOINT, json={"error": "invalid_grant"}, status=400)
    request = _request()

    assert get_fresh_access_token(request) is None
    assert request.session["oidc_id_token"] == "id-token"


@responses.activate
def test_fresh_token_refresh_token_not_rotated(oidc_settings):
    """A provider that sends no new refresh token breaks neither the call nor
    the logout, though django-lasuite fails to store it."""
    responses.post(
        TOKEN_ENDPOINT, json={"access_token": "new-access-token", "expires_in": 300}
    )
    request = _request()

    get_fresh_access_token(request)

    assert request.session["oidc_id_token"] == "id-token"


@responses.activate
def test_refreshed_tokens_are_stored_at_once(oidc_settings):
    """The end of the request may not store them, nor come before another one."""
    responses.post(TOKEN_ENDPOINT, json=REFRESHED)
    request = _request()

    get_fresh_access_token(request)

    stored = _stored(request)
    assert stored["oidc_access_token"] == "new-access-token"
    assert get_oidc_refresh_token(stored) == "new-refresh-token"
    assert stored["oidc_id_token"] == "id-token"
    assert stored["oidc_id_token_expiration"] > time.time()


@responses.activate
def test_refreshed_tokens_survive_a_failed_call(oidc_settings):
    """Django does not save the session of a 5xx response: the refresh token
    just used would stay, which the provider may have revoked."""
    oidc_settings.CONTACTS_BASE_URL = "http://contacts.test"
    responses.post(TOKEN_ENDPOINT, json=REFRESHED)
    responses.get("http://contacts.test/external_api/v1.0/search/", status=500)
    client = APIClient()
    client.force_login(
        factories.UserFactory(),
        backend="core.authentication.backends.OIDCAuthenticationBackend",
    )
    session = client.session
    session["oidc_access_token"] = "old-access-token"
    session["oidc_id_token_expiration"] = time.time() - 100
    store_oidc_refresh_token(session, "refresh-token")
    session.save()

    response = client.get(reverse("address-book-search"), {"q": "dup"})

    assert response.status_code == 503
    assert client.session["oidc_access_token"] == "new-access-token"
    assert get_oidc_refresh_token(client.session) == "new-refresh-token"


@responses.activate
@pytest.mark.parametrize("refused_token", [None, "old-access-token"])
def test_tokens_refreshed_by_another_request(oidc_settings, refused_token):
    """A request started before another one refreshed takes its tokens: the
    provider may refuse the same refresh token twice."""
    responses.post(TOKEN_ENDPOINT, json=REFRESHED)
    request = _request()
    other = _same_session(request)

    get_fresh_access_token(request)
    token = get_fresh_access_token(other, refused_token=refused_token)

    assert token == "new-access-token"
    assert get_oidc_refresh_token(other.session) == "new-refresh-token"
    assert len(responses.calls) == 1


@responses.activate
def test_refresh_waits_for_the_one_running(oidc_settings, monkeypatch):
    """Two requests at once refresh once."""
    request = _request()
    other = _same_session(request)
    lock_key = f"oidc_refresh_lock:{request.session.session_key}"
    cache.add(lock_key, "another request")

    def finish_the_other(_seconds):
        other.session["oidc_access_token"] = "their-access-token"
        other.session["oidc_id_token_expiration"] = time.time() + 300
        other.session.save()
        cache.delete(lock_key)

    monkeypatch.setattr(tokens.time, "sleep", finish_the_other)

    assert get_fresh_access_token(request) == "their-access-token"
    assert not responses.calls
    assert cache.get(lock_key) is None


@responses.activate
def test_refresh_gives_up_on_one_too_long(oidc_settings, monkeypatch):
    """Past the wait, no token, and the lock stays to whom holds it."""
    monkeypatch.setattr(tokens, "REFRESH_LOCK_WAIT", 0)
    request = _request()
    lock_key = f"oidc_refresh_lock:{request.session.session_key}"
    cache.add(lock_key, "another request")

    assert get_fresh_access_token(request) is None
    assert RefreshOIDCAccessToken(MagicMock()).process_request(request).status_code == (
        401
    )
    assert not responses.calls
    assert cache.get(lock_key) == "another request"


@responses.activate
def test_refused_token_refreshed(oidc_settings):
    """A token refused is refreshed, though the session still trusts it."""
    responses.post(TOKEN_ENDPOINT, json=REFRESHED)
    request = _request(expired=False)

    token = get_fresh_access_token(request, refused_token="old-access-token")

    assert token == "new-access-token"


@responses.activate
def test_refused_token_not_refreshed_leaves_the_session(oidc_settings):
    """Failing to replace a token changes nothing for the other calls using
    it, whose failure may log the user out."""
    responses.post(TOKEN_ENDPOINT, json={"error": "invalid_grant"}, status=400)
    request = _request(expired=False)
    before = dict(request.session.items())

    assert get_fresh_access_token(request, refused_token="old-access-token") is None

    assert dict(request.session.items()) == before
    assert dict(_stored(request).items()) == before


@responses.activate
def test_refresh_once_logged_out(oidc_settings):
    """Logged out from another tab meanwhile, nothing is refreshed."""
    request = _request()
    _stored(request).delete(request.session.session_key)

    assert get_fresh_access_token(request) is None
    assert not responses.calls


@responses.activate
def test_logged_out_during_the_refresh(oidc_settings):
    """The session of a user who logs out meanwhile is not stored again."""
    request = _request()

    def log_out(_request):
        _stored(request).delete(request.session.session_key)
        return 200, {}, json.dumps(REFRESHED)

    responses.add_callback("POST", TOKEN_ENDPOINT, log_out)

    get_fresh_access_token(request)

    assert not request.session.exists(request.session.session_key)
