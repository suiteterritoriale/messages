"""Refresh of the OIDC access token of the session.

Every refresh in Messages goes through this module, which adds to the one of
django-lasuite:

- One request at a time refreshes the token of a session, the others take the
  tokens it got: an identity provider that revokes a refresh token once used
  refuses the second request, which would then put the old tokens back.
- The tokens are stored at once: Django does not save the session of a 5xx
  response, and the only refresh token still valid would be lost with it.
- The ID token is kept. django-lasuite stores None after each refresh, while
  the logout view needs it as ``id_token_hint`` to end the session at the
  identity provider: without it, the provider signs the same identity back in.

TODO: stop restoring the ID token once django-lasuite keeps it.
"""

import logging
import time
import uuid
from contextlib import contextmanager

from django.core.cache import cache
from django.utils.decorators import decorator_from_middleware

from lasuite.oidc_login.middleware import (
    RefreshOIDCAccessToken as LaSuiteRefreshOIDCAccessToken,
)

logger = logging.getLogger(__name__)

# What a refresh changes in the session.
TOKEN_SESSION_KEYS = (
    "oidc_access_token",
    "oidc_id_token",
    "oidc_refresh_token",
    "oidc_id_token_expiration",
)
# Seconds. The lock of a worker that stops in the middle of a refresh ends then.
REFRESH_LOCK_TTL = 30
# Seconds. Longer than the identity provider is waited for (OIDC_TIMEOUT, 3 by
# default): past it, the refresh waited for has most likely failed.
REFRESH_LOCK_WAIT = 5


@contextmanager
def _refresh_lock(session_key):
    """Let one request at a time refresh the tokens of a session.

    Gives whether the lock was obtained.
    """
    key = f"oidc_refresh_lock:{session_key}"
    owner = uuid.uuid4().hex
    deadline = time.monotonic() + REFRESH_LOCK_WAIT
    while not cache.add(key, owner, REFRESH_LOCK_TTL):
        if time.monotonic() >= deadline:
            yield False
            return
        time.sleep(0.05)
    try:
        yield True
    finally:
        # Ended before the refresh did, the lock may be another request's.
        if cache.get(key) == owner:
            cache.delete(key)


def _stored_session(session):
    """*session* as it is stored now, or None once the user logged out."""
    stored = type(session)(session.session_key)
    # Loads it: the key is dropped when nothing is stored under it.
    stored.keys()
    return stored if stored.session_key else None


def _copy_tokens(source, target):
    """Give *target* the tokens of *source*, both sessions."""
    for key in TOKEN_SESSION_KEYS:
        value = source.get(key)
        if value is None:
            target.pop(key, None)
        elif target.get(key) != value:
            target[key] = value


class RefreshOIDCAccessToken(LaSuiteRefreshOIDCAccessToken):
    """Refresh the access token, once for all the requests of the session."""

    def process_request(self, request):
        """Refresh the access token if it expired, and store the new tokens."""
        if not self.is_expired(request):
            return None
        with _refresh_lock(request.session.session_key) as is_locked:
            stored = _stored_session(request.session) if is_locked else None
            if stored is None:
                return self.finish(request, prompt_reauth=False)
            # Another request may have refreshed them since this one started.
            _copy_tokens(stored, request.session)
            if not self.is_expired(request):
                return None
            failure = self._refresh(request)
            if failure is None and (stored := _stored_session(request.session)):
                _copy_tokens(request.session, stored)
                stored.save()
            return failure

    def _refresh(self, request):
        """Refresh the access token, then restore the ID token."""
        id_token = request.session.get("oidc_id_token")
        try:
            return super().process_request(request)
        finally:
            # Also when the refresh raises: django-lasuite wipes the ID token
            # before storing the refresh token, which fails if the provider
            # sent none.
            if id_token and not request.session.get("oidc_id_token"):
                request.session["oidc_id_token"] = id_token


class BackgroundRefresh(RefreshOIDCAccessToken):
    """The refresh for a call whose failure is hidden from the user.

    With *refused_token*, refresh that token even if the session still trusts
    it, unless another request replaced it already.
    """

    def __init__(self, refused_token=None):
        super().__init__(lambda _request: None)
        self.refused_token = refused_token

    def is_expired(self, request):
        """Whether the session needs another access token."""
        if self.refused_token is None:
            return super().is_expired(request)
        return (
            self.is_refreshable_url(request)
            and request.session.get("oidc_access_token") == self.refused_token
        )

    def finish(self, request, prompt_reauth=True):
        """Prompt for no reauthentication: nothing would follow it, and its
        state would stay in the session."""
        return super().finish(request, prompt_reauth=False)


refresh_oidc_access_token = decorator_from_middleware(RefreshOIDCAccessToken)


def get_fresh_access_token(request, refused_token=None):
    """Return the access token of the session, refreshed if expired, or None.

    A token refused though the session still trusts it is given as
    *refused_token*, to get another one.

    Unlike ``refresh_oidc_access_token``, a token that cannot be refreshed
    gives None instead of a 401 that logs the user out: for the calls whose
    failure the caller hides.
    """
    try:
        failure = BackgroundRefresh(refused_token).process_request(request)
    except Exception:  # pylint: disable=broad-exception-caught
        logger.exception("Refreshing the OIDC access token failed")
        return None
    if failure is not None:
        return None
    return request.session.get("oidc_access_token")
