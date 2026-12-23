"""Client of the external API of Contacts."""
# pylint: disable=redefined-outer-name

import json
import logging
from types import SimpleNamespace
from unittest.mock import patch

from django.core.cache import cache
from django.test import override_settings

import pytest
import requests
import responses

from core.services.contacts import (
    AddressBookEntry,
    ContactsClient,
    ContactsRefusedError,
    ContactsRequestError,
    ContactsUnavailableError,
    ContactsUnknownUserError,
    is_contacts_enabled,
    is_reporting_enabled,
)
from core.services.contacts.client import (
    FAILURES_THRESHOLD,
    UNAVAILABLE_CACHE_KEY,
    ChannelAuth,
    TokenAuth,
)

API = "http://contacts.test/external_api/v1.0"

JEAN = {
    "@type": "Card",
    "uid": "urn:uuid:11111111-1111-1111-1111-111111111111",
    "kind": "individual",
    "name": {"full": "Jean Dupont"},
    "emails": {
        "e1": {"address": "jean@perso.example"},
        "e2": {"address": "jean.dupont@brigny.example", "pref": 1},
    },
    "numerique.gouv.fr:scope": "personal",
}
MAIRIE = {
    "@type": "Card",
    "uid": "urn:uuid:33333333-3333-3333-3333-333333333333",
    "kind": "org",
    "name": {"full": "Mairie de Brigny"},
    "emails": {"e1": {"address": "mairie@brigny.example"}},
    "numerique.gouv.fr:scope": "organization",
}
SERVICES = {
    "@type": "Card",
    "uid": "urn:uuid:22222222-2222-2222-2222-222222222222",
    "kind": "group",
    "name": {"full": "Services techniques"},
    "numerique.gouv.fr:scope": "organization",
    "numerique.gouv.fr:membersCount": 8,
}


@pytest.fixture(autouse=True)
def clear_cache():
    """Each test starts with Contacts deemed available."""
    cache.clear()
    yield
    cache.clear()


def _token_client(session):
    """A client calling Contacts with the token of *session*."""
    request = SimpleNamespace(session=session)
    return ContactsClient("http://contacts.test/", TokenAuth(request), 2)


def _session_token(request, refused_token=None):
    """The token of the session, deemed fresh."""
    return request.session.get("oidc_access_token")


@pytest.fixture
def client():
    """A client calling Contacts as the user, whose session holds a token."""
    with patch(
        "core.services.contacts.client.get_fresh_access_token",
        side_effect=_session_token,
    ):
        yield _token_client({"oidc_access_token": "user-token"})


@pytest.fixture
def channel_client():
    """A client calling Contacts through a channel, as reports do."""
    user = SimpleNamespace(email="agent@brigny.example", sub="agent-sub")
    return ContactsClient(
        "http://contacts.test/", ChannelAuth("channel-id", "secret", user), 2
    )


class TestEntries:
    """JSContact cards become address book entries."""

    def test_person(self):
        """A person comes with every address, the preferred one first."""
        assert AddressBookEntry.from_card(JEAN) == AddressBookEntry(
            id="11111111-1111-1111-1111-111111111111",
            kind="individual",
            name="Jean Dupont",
            email="jean.dupont@brigny.example",
            emails=("jean.dupont@brigny.example", "jean@perso.example"),
        )

    def test_addresses_order(self):
        """The preferred addresses first, the others in the order of the card."""
        card = {
            **JEAN,
            "emails": {
                "e1": {"address": "c@brigny.example"},
                "e2": {"address": "b@brigny.example", "pref": 2},
                "e3": {"address": "d@brigny.example"},
                "e4": {"address": "a@brigny.example", "pref": 1},
            },
        }

        assert AddressBookEntry.from_card(card).emails == (
            "a@brigny.example",
            "b@brigny.example",
            "c@brigny.example",
            "d@brigny.example",
        )

    def test_address_listed_once(self):
        """An address the card holds twice, in another case, is listed once."""
        card = {
            **JEAN,
            "emails": {
                "e1": {"address": "Jean@Perso.example", "pref": 1},
                "e2": {"address": "jean@perso.example"},
                "e3": {"invalid": "entry"},
            },
        }

        entry = AddressBookEntry.from_card(card)

        assert entry.email == "Jean@Perso.example"
        assert entry.emails == ("Jean@Perso.example",)

    def test_group(self):
        """A group comes with the number of its members."""
        entry = AddressBookEntry.from_card(SERVICES)

        assert entry.kind == "group"
        assert entry.email is None
        assert entry.emails == ()
        assert entry.members_count == 8
        assert entry.scope == "organization"

    @pytest.mark.parametrize("name", ["jean@perso.example", "jean.dupont"])
    def test_made_up_name(self, name):
        """A name Contacts made up from one of the addresses is no name."""
        card = {**JEAN, "name": {"full": name}, "numerique.gouv.fr:isCollected": True}

        assert AddressBookEntry.from_card(card).name == ""

    def test_name_like_a_local_part(self):
        """A single word stays, also the local part of one of the addresses."""
        card = {**JEAN, "name": {"full": "Jean"}}

        assert AddressBookEntry.from_card(card).name == "Jean"

    def test_group_keeps_its_name(self):
        """A group keeps the name it was given, also one its address says."""
        card = {
            **SERVICES,
            "name": {"full": "services.techniques"},
            "emails": {"e1": {"address": "services.techniques@brigny.example"}},
        }

        assert AddressBookEntry.from_card(card).name == "services.techniques"

    def test_organization(self):
        """An organization comes with its address, as a person."""
        assert AddressBookEntry.from_card(MAIRIE) == AddressBookEntry(
            id="33333333-3333-3333-3333-333333333333",
            kind="org",
            name="Mairie de Brigny",
            email="mairie@brigny.example",
            scope="organization",
            emails=("mairie@brigny.example",),
        )

    def test_first_address_without_preference(self):
        """Without a preferred address, the first one."""
        card = {
            **JEAN,
            "emails": {
                "e1": {"address": "jean@perso.example"},
                "e2": {"address": "jean.dupont@brigny.example"},
            },
        }

        assert AddressBookEntry.from_card(card).email == "jean@perso.example"

    def test_unknown_kind(self):
        """A card of another kind is left out."""
        assert AddressBookEntry.from_card({**JEAN, "kind": "location"}) is None

    def test_photo(self):
        """The photo comes as Contacts gives it, a signed URL for one it stores."""
        url = "https://contacts.test/external_api/v1.0/photos/signed-token/"
        card = {**JEAN, "media": {"m1": {"kind": "photo", "uri": url}}}

        assert AddressBookEntry.from_card(card).photo_url == url

    def test_no_photo(self):
        """A card without media has no photo."""
        assert AddressBookEntry.from_card(JEAN).photo_url is None

    def test_preferred_photo(self):
        """The preferred photo, else the first, never a media of another kind."""
        card = {
            **JEAN,
            "media": {
                "m1": {"kind": "logo", "uri": "https://brigny.example/logo.png"},
                "m2": {"kind": "photo", "uri": "https://brigny.example/old.png"},
                "m3": {
                    "kind": "photo",
                    "uri": "https://brigny.example/new.png",
                    "pref": 1,
                },
            },
        }

        assert AddressBookEntry.from_card(card).photo_url == (
            "https://brigny.example/new.png"
        )

    @pytest.mark.parametrize(
        "uri",
        [
            "javascript:alert(1)",
            "data:image/png;base64,iVBORw0KGgo=",
            "/external_api/v1.0/photos/signed-token/",
            "https://[brigny.example/photo.png",
            None,
        ],
    )
    def test_photo_not_loadable(self, uri):
        """A photo the browser should not load as it is is left out."""
        card = {
            **JEAN,
            "media": {
                "m1": {"kind": "photo", "uri": uri, "pref": 1},
                "m2": {"kind": "photo", "uri": "http://localhost:8971/photo/"},
            },
        }

        assert AddressBookEntry.from_card(card).photo_url == (
            "http://localhost:8971/photo/"
        )


@responses.activate
def test_search(client):
    """Contacts sees the user's own token, and answers with what they see."""
    responses.get(
        f"{API}/search/",
        json={"results": [JEAN, MAIRIE, SERVICES, {"kind": "location"}]},
    )

    entries = client.search("dup", limit=7)

    assert [entry.kind for entry in entries] == ["individual", "org", "group"]
    sent = responses.calls[0].request
    assert sent.headers["Authorization"] == "Bearer user-token"
    assert sent.params == {"q": "dup", "kind": "individual,org,group", "limit": "7"}


@responses.activate
def test_refused_token_is_renewed_once():
    """The session may still trust a token Contacts finds expired."""
    session = {"oidc_access_token": "old-token"}
    responses.get(f"{API}/search/", status=401)
    responses.get(f"{API}/search/", json={"results": [JEAN]})

    def fresh_token(request, refused_token=None):
        if refused_token == "old-token":
            request.session["oidc_access_token"] = "new-token"
        return request.session["oidc_access_token"]

    with patch(
        "core.services.contacts.client.get_fresh_access_token",
        side_effect=fresh_token,
    ):
        entries = _token_client(session).search("dup")

    assert len(entries) == 1
    assert [call.request.headers["Authorization"] for call in responses.calls] == [
        "Bearer old-token",
        "Bearer new-token",
    ]


@responses.activate
@pytest.mark.parametrize("renewed", ["old-token", None])
def test_refused_token_not_renewed(renewed):
    """Without another token, Contacts is not called again."""
    responses.get(f"{API}/search/", status=401)

    with patch(
        "core.services.contacts.client.get_fresh_access_token",
        side_effect=["old-token", renewed],
    ):
        with pytest.raises(ContactsRefusedError):
            _token_client({}).search("dup")

    assert len(responses.calls) == 1


def test_no_token_in_the_session():
    """Without a token, Contacts is not called at all."""
    with patch(
        "core.services.contacts.client.get_fresh_access_token",
        side_effect=_session_token,
    ):
        with pytest.raises(ContactsUnavailableError):
            _token_client({}).search("dup")


@responses.activate
def test_failures_leave_contacts_alone(client, caplog):
    """Once it keeps failing, Contacts is no longer waited for."""
    responses.get(f"{API}/search/", body=requests.Timeout("http://x/?q=secret"))

    with caplog.at_level(logging.WARNING):
        for _ in range(FAILURES_THRESHOLD):
            with pytest.raises(ContactsUnavailableError):
                client.search("secret")

    assert cache.get(UNAVAILABLE_CACHE_KEY)
    with pytest.raises(ContactsUnavailableError):
        client.search("secret")
    assert len(responses.calls) == FAILURES_THRESHOLD
    # What the user typed stays out of the logs.
    assert "secret" not in caplog.text


@responses.activate
def test_server_errors_count_as_failures(client):
    """A failing Contacts is left alone like an unreachable one."""
    responses.get(f"{API}/search/", status=502)

    for _ in range(FAILURES_THRESHOLD):
        with pytest.raises(ContactsUnavailableError):
            client.search("dup")

    assert cache.get(UNAVAILABLE_CACHE_KEY)


@responses.activate
@pytest.mark.parametrize(
    ("status", "error"),
    [
        (401, ContactsRefusedError),
        (403, ContactsRefusedError),
        # A throttled user may call again later.
        (429, ContactsUnavailableError),
    ],
)
def test_refusal_is_not_an_outage(client, status, error):
    """A refused token or channel does not stop the calls of other users."""
    responses.get(f"{API}/search/", status=status)

    for _ in range(FAILURES_THRESHOLD):
        with pytest.raises(ContactsUnavailableError) as raised:
            client.search("dup")
        assert type(raised.value) is error

    assert not cache.get(UNAVAILABLE_CACHE_KEY)


@pytest.mark.parametrize(
    "answer",
    [
        # Search results come under "results": a bare list is another shape.
        [JEAN],
        {"results": "nope"},
        {},
    ],
)
@responses.activate
def test_unexpected_answer(client, answer):
    """An answer of another shape is an unavailable Contacts, not a crash."""
    responses.get(f"{API}/search/", json=answer)

    with pytest.raises(ContactsUnavailableError):
        client.search("dup")


@responses.activate
def test_group_members_pages_up_to_the_cap(client):
    """Members come page after page, no more than asked for."""
    member = {**JEAN, "emails": {}}
    responses.get(
        f"{API}/groups/{SERVICES['uid'][9:]}/members/",
        json={
            "count": 300,
            "next": "http://contacts.test/next",
            "previous": None,
            "group": SERVICES,
            "results": [member] * 200,
        },
    )
    responses.get(
        f"{API}/groups/{SERVICES['uid'][9:]}/members/",
        json={
            "count": 300,
            "next": None,
            "previous": "http://contacts.test/previous",
            "group": SERVICES,
            "results": [member] * 100,
        },
    )

    result = client.group_members(SERVICES["uid"][9:], max_members=250)

    assert result.group.name == "Services techniques"
    assert result.count == 300
    assert len(result.members) == 250
    # Members without an address are listed, to be named to the user.
    assert result.members[0].email is None
    assert [call.request.params["page"] for call in responses.calls] == ["1", "2"]


@responses.activate
@pytest.mark.parametrize(("status", "created"), [(201, True), (200, False)])
def test_add_contact(client, status, created):
    """Adding twice tells the contact already exists, and creates nothing."""
    responses.post(f"{API}/contacts/", json=JEAN, status=status)

    entry, was_created = client.add_contact("jean.dupont@brigny.example", "Jean")

    assert entry.name == "Jean Dupont"
    assert was_created is created
    assert json.loads(responses.calls[0].request.body) == {
        "email": "jean.dupont@brigny.example",
        "name": "Jean",
    }


@responses.activate
def test_add_contact_refused(client):
    """Why Contacts refuses an address is told to the user."""
    responses.post(
        f"{API}/contacts/", json={"email": ["This is your own address."]}, status=400
    )

    with pytest.raises(ContactsRequestError) as error:
        client.add_contact("agent@brigny.example")

    assert error.value.status_code == 400
    assert error.value.detail == {"email": ["This is your own address."]}


@responses.activate
@pytest.mark.parametrize(
    "email",
    [
        "jean.dupont@brigny.example",
        # Any address of the card, in any case.
        "Jean@Perso.Example",
    ],
)
def test_find_contact(client, email):
    """The card holding the address is the contact."""
    responses.get(f"{API}/search/", json={"results": [JEAN]})

    entry = client.find_contact(email)

    assert entry.id == "11111111-1111-1111-1111-111111111111"
    assert responses.calls[0].request.params == {
        "q": email,
        "kind": "individual,org",
        "limit": "10",
    }


@responses.activate
@pytest.mark.parametrize(
    "results",
    [
        [],
        # Found by the search, but holding a longer address.
        [{**JEAN, "emails": {"e1": {"address": "xjean@perso.example"}}}],
        # Collected by Contacts, not in the address book.
        [{**JEAN, "numerique.gouv.fr:isCollected": True}],
    ],
)
def test_find_no_contact(client, results):
    """No card holding the very address: no contact."""
    responses.get(f"{API}/search/", json={"results": results})

    assert client.find_contact("jean@perso.example") is None


@responses.activate
def test_find_an_organization(client):
    """An organization holding the address is the contact."""
    responses.get(f"{API}/search/", json={"results": [MAIRIE]})

    assert client.find_contact("mairie@brigny.example").kind == "org"


@responses.activate
def test_find_contact_past_a_collected_address(client):
    """The contact comes after the collected address of the same person."""
    responses.get(
        f"{API}/search/",
        json={
            "results": [
                {**JEAN, "numerique.gouv.fr:isCollected": True, "uid": "urn:uuid:x"},
                JEAN,
            ]
        },
    )

    assert client.find_contact("jean@perso.example").id == JEAN["uid"][9:]


@responses.activate
def test_report_sent(channel_client):
    """The people written to go to Contacts, on behalf of the user."""
    responses.post(f"{API}/interactions/", status=204)

    channel_client.report_sent(
        [("jean@perso.example", "Jean Dupont"), ("ana@x.example", "")]
    )

    request = responses.calls[0].request
    assert json.loads(request.body) == {
        "kind": "email_sent",
        "items": [
            {"email": "jean@perso.example", "name": "Jean Dupont"},
            {"email": "ana@x.example", "name": ""},
        ],
        "on_behalf_of": "agent@brigny.example",
        "sub": "agent-sub",
    }
    # An address in the URL would end up in access logs.
    assert request.url == f"{API}/interactions/"
    assert request.headers["X-Channel-Id"] == "channel-id"
    assert request.headers["X-API-Key"] == "secret"


@responses.activate
def test_report_sent_refused(channel_client):
    """A report Contacts finds wrong is not mistaken for Contacts being down."""
    responses.post(
        f"{API}/interactions/",
        json={"type": "validation_error", "errors": []},
        status=400,
    )

    with pytest.raises(ContactsRequestError):
        channel_client.report_sent([("jean@perso.example", "")])

    assert cache.get(UNAVAILABLE_CACHE_KEY) is None


@responses.activate
def test_report_for_a_user_without_sub(channel_client):
    """The email alone names a user Messages has no sub for."""
    responses.post(f"{API}/interactions/", status=204)
    channel_client.auth.user.sub = None

    channel_client.report_sent([("jean@perso.example", "")])

    body = json.loads(responses.calls[0].request.body)
    assert body["on_behalf_of"] == "agent@brigny.example"
    assert "sub" not in body


@responses.activate
@pytest.mark.parametrize(
    ("answer", "error"),
    [
        ({"json": {"errors": [{"code": "unknown_user"}]}}, ContactsUnknownUserError),
        ({"json": {"errors": [{"code": "permission_denied"}]}}, ContactsRefusedError),
        # Not from Contacts itself: a proxy in front of it.
        ({"body": "Forbidden"}, ContactsRefusedError),
        ({"json": {"errors": []}}, ContactsRefusedError),
        ({"json": ["Forbidden"]}, ContactsRefusedError),
    ],
)
def test_an_unknown_user_is_not_a_refused_channel(channel_client, answer, error):
    """Only the code of Contacts tells that the next user may go through."""
    responses.post(f"{API}/interactions/", status=403, **answer)

    with pytest.raises(ContactsRefusedError) as raised:
        channel_client.report_sent([("jean@perso.example", "")])

    assert raised.type is error


@responses.activate
def test_report_history(channel_client):
    """The history goes as it is, on behalf of the user."""
    responses.post(f"{API}/interactions/history/", status=204)
    items = [
        {
            "email": "jean@perso.example",
            "name": "Jean Dupont",
            "count": 1,
            "last_at": "2026-12-01T09:00:00+00:00",
            "recent": [{"at": "2026-12-01T09:00:00+00:00", "people": 2}],
        }
    ]

    channel_client.report_history(items)

    assert json.loads(responses.calls[0].request.body) == {
        "kind": "email_sent",
        "items": items,
        "on_behalf_of": "agent@brigny.example",
        "sub": "agent-sub",
    }


@responses.activate
def test_a_client_without_breaker_stays_out_of_it(channel_client):
    """Its failures do not make Contacts be left alone, nor stop its calls."""
    channel_client.breaker = False
    responses.post(f"{API}/interactions/history/", status=503)

    for _ in range(FAILURES_THRESHOLD):
        with pytest.raises(ContactsUnavailableError):
            channel_client.report_history([])
    assert not cache.get(UNAVAILABLE_CACHE_KEY)

    cache.set(UNAVAILABLE_CACHE_KEY, True)
    with pytest.raises(ContactsUnavailableError):
        channel_client.report_history([])
    assert len(responses.calls) == FAILURES_THRESHOLD + 1


@pytest.mark.parametrize(
    ("overrides", "enabled"),
    [
        ({}, True),
        # Reports need the channel, the worker having no session.
        ({"OIDC_STORE_ACCESS_TOKEN": False}, True),
        ({"CONTACTS_BASE_URL": None}, False),
        ({"CONTACTS_CHANNEL_ID": None}, False),
        ({"CONTACTS_CHANNEL_API_KEY": None}, False),
    ],
)
def test_is_reporting_enabled(overrides, enabled):
    """Reports are sent only through a channel."""
    settings = {
        "CONTACTS_BASE_URL": "http://contacts.test",
        "CONTACTS_CHANNEL_ID": "channel-id",
        "CONTACTS_CHANNEL_API_KEY": "secret",
        **overrides,
    }
    with override_settings(**settings):
        assert is_reporting_enabled() is enabled


@pytest.mark.parametrize(
    ("overrides", "enabled"),
    [
        ({}, True),
        ({"CONTACTS_BASE_URL": None}, False),
        # The calls of the user need the token of their session.
        ({"OIDC_STORE_ACCESS_TOKEN": False}, False),
    ],
)
def test_is_contacts_enabled(overrides, enabled):
    """Contacts is called only once Messages has what it needs to."""
    settings = {
        "CONTACTS_BASE_URL": "http://contacts.test",
        "OIDC_STORE_ACCESS_TOKEN": True,
        **overrides,
    }
    with override_settings(**settings):
        assert is_contacts_enabled() is enabled
