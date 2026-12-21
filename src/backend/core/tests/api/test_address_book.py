"""Relay to the address book of the user, kept by Contacts."""
# pylint: disable=redefined-outer-name

import time

from django.core.cache import cache
from django.test import override_settings
from django.urls import reverse

import pytest
import responses
from rest_framework.test import APIClient

from core import factories

pytestmark = pytest.mark.django_db

API = "http://contacts.test/external_api/v1.0"
GROUP_ID = "22222222-2222-2222-2222-222222222222"
PHOTO_URL = "https://contacts.test/external_api/v1.0/photos/signed-token/"
JEAN = {
    "uid": "urn:uuid:11111111-1111-1111-1111-111111111111",
    "kind": "individual",
    "name": {"full": "Jean Dupont"},
    "emails": {"e1": {"address": "jean.dupont@brigny.example", "pref": 1}},
    "media": {"m1": {"kind": "photo", "uri": PHOTO_URL}},
}
SERVICES = {
    "uid": f"urn:uuid:{GROUP_ID}",
    "kind": "group",
    "name": {"full": "Services techniques"},
    "numerique.gouv.fr:membersCount": 2,
    "numerique.gouv.fr:scope": "organization",
}
CONTACTS = {
    "CONTACTS_BASE_URL": "http://contacts.test",
    "OIDC_STORE_ACCESS_TOKEN": True,
}


@pytest.fixture(autouse=True)
def clear_cache():
    """Each test starts with Contacts deemed available."""
    cache.clear()


@pytest.fixture
def api_client():
    """A client of a logged in user, whose session holds an access token."""
    client = APIClient()
    client.force_login(factories.UserFactory(email="agent@brigny.example"))
    session = client.session
    session["oidc_access_token"] = "user-token"
    session["oidc_id_token_expiration"] = time.time() + 300
    session.save()
    return client


@responses.activate
@override_settings(**CONTACTS)
def test_search(api_client):
    """People and groups, as Contacts ranks them, with their photo."""
    responses.get(f"{API}/search/", json={"results": [JEAN, SERVICES]})

    response = api_client.get(
        reverse("address-book-search"), {"q": " dup ", "limit": 7}
    )

    assert response.status_code == 200
    assert response.json() == [
        {
            "id": "11111111-1111-1111-1111-111111111111",
            "kind": "individual",
            "name": "Jean Dupont",
            "email": "jean.dupont@brigny.example",
            "emails": ["jean.dupont@brigny.example"],
            "members_count": None,
            "scope": "personal",
            "photo_url": PHOTO_URL,
        },
        {
            "id": GROUP_ID,
            "kind": "group",
            "name": "Services techniques",
            "email": None,
            "emails": [],
            "members_count": 2,
            "scope": "organization",
            "photo_url": None,
        },
    ]
    sent = responses.calls[0].request
    assert sent.params["q"] == "dup"
    assert sent.params["limit"] == "7"
    assert sent.headers["Authorization"] == "Bearer user-token"


@responses.activate
@override_settings(**CONTACTS)
def test_search_nothing_typed(api_client):
    """Nothing typed, nothing asked to Contacts."""
    response = api_client.get(reverse("address-book-search"), {"q": "  "})

    assert response.status_code == 200
    assert response.json() == []
    assert not responses.calls


@override_settings(CONTACTS_BASE_URL=None)
def test_search_contacts_off(api_client):
    """Contacts off, the address book is unavailable."""
    response = api_client.get(reverse("address-book-search"), {"q": "dup"})

    assert response.status_code == 503


@responses.activate
@override_settings(**CONTACTS)
def test_search_contacts_down(api_client):
    """Contacts down, the address book is unavailable, nothing breaks."""
    responses.get(f"{API}/search/", status=500)

    response = api_client.get(reverse("address-book-search"), {"q": "dup"})

    assert response.status_code == 503


def test_anonymous():
    """The address book is the user's: no user, no address book."""
    response = APIClient().get(reverse("address-book-search"), {"q": "dup"})

    assert response.status_code == 401


@responses.activate
@override_settings(**CONTACTS, MAX_RECIPIENTS_PER_MESSAGE=500)
def test_group_members(api_client):
    """A group comes with its members, also those without an address."""
    responses.get(
        f"{API}/groups/{GROUP_ID}/members/",
        json={
            "count": 2,
            "next": None,
            "previous": None,
            "group": SERVICES,
            "results": [JEAN, {**JEAN, "uid": "urn:uuid:3", "emails": {}}],
        },
    )

    response = api_client.get(
        reverse("address-book-group-members", kwargs={"group_id": GROUP_ID})
    )

    assert response.status_code == 200
    data = response.json()
    assert data["group"]["name"] == "Services techniques"
    assert data["count"] == 2
    assert [member["email"] for member in data["members"]] == [
        "jean.dupont@brigny.example",
        None,
    ]


@responses.activate
@override_settings(**CONTACTS)
def test_group_members_unknown_group(api_client):
    """A group the user does not see is not found."""
    responses.get(
        f"{API}/groups/{GROUP_ID}/members/",
        json={"detail": "Group not found."},
        status=404,
    )

    response = api_client.get(
        reverse("address-book-group-members", kwargs={"group_id": GROUP_ID})
    )

    assert response.status_code == 404


@responses.activate
@override_settings(**CONTACTS)
@pytest.mark.parametrize("status", [201, 200])
def test_add_contact(api_client, status):
    """Created, or already there: Contacts tells, Messages relays."""
    responses.post(f"{API}/contacts/", json=JEAN, status=status)

    response = api_client.post(
        reverse("address-book-contacts"),
        {"email": "jean.dupont@brigny.example", "name": " Jean Dupont "},
        format="json",
    )

    assert response.status_code == status
    assert response.json()["name"] == "Jean Dupont"
    assert responses.calls[0].request.body == (
        b'{"email": "jean.dupont@brigny.example", "name": "Jean Dupont"}'
    )


@responses.activate
@override_settings(**CONTACTS)
def test_add_contact_refused_by_contacts(api_client):
    """Why Contacts refuses an address reaches the user."""
    responses.post(
        f"{API}/contacts/", json={"email": ["This is your own address."]}, status=400
    )

    response = api_client.post(
        reverse("address-book-contacts"),
        {"email": "agent@brigny.example"},
        format="json",
    )

    assert response.status_code == 400
    assert response.json() == {"email": ["This is your own address."]}


@override_settings(**CONTACTS)
def test_add_contact_not_an_address(api_client):
    """What is not an address never reaches Contacts."""
    response = api_client.post(
        reverse("address-book-contacts"), {"email": "a, b@c.d"}, format="json"
    )

    assert response.status_code == 400


@responses.activate
@override_settings(**CONTACTS)
def test_find_contact(api_client):
    """The contact holding the address, if the address book has one."""
    responses.get(f"{API}/search/", json={"results": [JEAN]})

    response = api_client.get(
        reverse("address-book-contacts"), {"email": "Jean.Dupont@brigny.example"}
    )

    assert response.status_code == 200
    contact = response.json()["contact"]
    assert contact["id"] == "11111111-1111-1111-1111-111111111111"
    assert contact["photo_url"] == PHOTO_URL


@responses.activate
@override_settings(**CONTACTS)
def test_find_no_contact(api_client):
    """An address the address book does not hold: no contact."""
    responses.get(f"{API}/search/", json={"results": []})

    response = api_client.get(
        reverse("address-book-contacts"), {"email": "jean.dupont@brigny.example"}
    )

    assert response.status_code == 200
    assert response.json() == {"contact": None}


@override_settings(**CONTACTS)
@pytest.mark.parametrize("email", ["", "a, b@c.d"])
def test_find_contact_not_an_address(api_client, email):
    """What is not an address never reaches Contacts."""
    response = api_client.get(reverse("address-book-contacts"), {"email": email})

    assert response.status_code == 400
