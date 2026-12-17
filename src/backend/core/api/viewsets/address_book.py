"""Relay to the address book of the user, kept by Contacts.

The frontend never calls Contacts itself: Messages holds the credentials, in
the session or as a channel. Contacts being unavailable never blocks writing
a message, the mailbox's own suggestions are still there.
"""

from django.conf import settings
from django.core.exceptions import ValidationError as DjangoValidationError

from drf_spectacular.utils import OpenApiParameter, OpenApiResponse, extend_schema
from rest_framework import permissions, status
from rest_framework.response import Response
from rest_framework.views import APIView

from core.api import serializers
from core.mda.addresses import AddrSpecValidator
from core.services.contacts import (
    ContactsRequestError,
    ContactsUnavailableError,
    get_contacts_client,
)

# Contacts refuses longer queries.
MAX_QUERY_LENGTH = 200
DEFAULT_SEARCH_LIMIT = 10
MAX_SEARCH_LIMIT = 50
# The most members a group is expanded into when recipients are not capped.
MAX_GROUP_MEMBERS = 1000

UNAVAILABLE_RESPONSE = OpenApiResponse(description="Contacts is unavailable")


def _relay(call):
    """Answer with what *call* returns, or with why Contacts could not help."""
    try:
        return call()
    except ContactsRequestError as error:
        return Response(error.detail, status=error.status_code)
    except ContactsUnavailableError:
        return Response(
            {"detail": "The address book is unavailable."},
            status=status.HTTP_503_SERVICE_UNAVAILABLE,
        )


class AddressBookSearchView(APIView):
    """Search the address book of the user for recipients."""

    permission_classes = [permissions.IsAuthenticated]

    @extend_schema(
        operation_id="address_book_search",
        tags=["third-party/contacts"],
        parameters=[
            OpenApiParameter("q", str, required=True, description="What is typed"),
            OpenApiParameter(
                "limit", int, required=False, description=f"Up to {MAX_SEARCH_LIMIT}"
            ),
        ],
        responses={
            200: serializers.AddressBookEntrySerializer(many=True),
            503: UNAVAILABLE_RESPONSE,
        },
    )
    def get(self, request):
        """People, organizations and groups of the user matching ``q``, best first."""
        query = request.query_params.get("q", "").strip()[:MAX_QUERY_LENGTH]
        try:
            limit = int(request.query_params.get("limit", DEFAULT_SEARCH_LIMIT))
        except ValueError:
            limit = DEFAULT_SEARCH_LIMIT
        limit = min(max(limit, 1), MAX_SEARCH_LIMIT)
        if not query:
            return Response([])
        return _relay(
            lambda: Response(
                serializers.AddressBookEntrySerializer(
                    get_contacts_client(request).search(query, limit), many=True
                ).data
            )
        )


class AddressBookGroupMembersView(APIView):
    """List the members of a group, to write to each of them."""

    permission_classes = [permissions.IsAuthenticated]

    @extend_schema(
        operation_id="address_book_group_members",
        tags=["third-party/contacts"],
        responses={
            200: serializers.AddressBookGroupMembersSerializer,
            404: OpenApiResponse(description="The user sees no such group"),
            503: UNAVAILABLE_RESPONSE,
        },
    )
    def get(self, request, group_id):
        """The group and its members, as many as a message may have recipients."""
        max_members = settings.MAX_RECIPIENTS_PER_MESSAGE or MAX_GROUP_MEMBERS
        return _relay(
            lambda: Response(
                serializers.AddressBookGroupMembersSerializer(
                    get_contacts_client(request).group_members(group_id, max_members)
                ).data
            )
        )


class AddressBookContactsView(APIView):
    """Find a contact in the address book of the user, or add a person to it."""

    permission_classes = [permissions.IsAuthenticated]

    @extend_schema(
        operation_id="address_book_find_contact",
        tags=["third-party/contacts"],
        parameters=[
            OpenApiParameter("email", str, required=True, description="The address"),
        ],
        responses={
            200: serializers.AddressBookContactLookupSerializer,
            400: OpenApiResponse(description="Not an address"),
            503: UNAVAILABLE_RESPONSE,
        },
    )
    def get(self, request):
        """The contact of the address book of the user holding the address.

        An address Contacts only collected from what the user did is not in
        their address book.
        """
        email = request.query_params.get("email", "").strip()
        try:
            AddrSpecValidator()(email)
        except DjangoValidationError:
            return Response(
                {"email": ["Enter a valid email address."]},
                status=status.HTTP_400_BAD_REQUEST,
            )
        return _relay(
            lambda: Response(
                serializers.AddressBookContactLookupSerializer(
                    {"contact": get_contacts_client(request).find_contact(email)}
                ).data
            )
        )

    @extend_schema(
        operation_id="address_book_add_contact",
        tags=["third-party/contacts"],
        request=serializers.AddressBookContactCreateSerializer,
        responses={
            201: serializers.AddressBookEntrySerializer,
            200: OpenApiResponse(
                serializers.AddressBookEntrySerializer,
                description="The user already sees a contact for this address",
            ),
            400: OpenApiResponse(description="Contacts refuses this address"),
            503: UNAVAILABLE_RESPONSE,
        },
    )
    def post(self, request):
        """Add the address to the personal contacts of the user, once.

        From any mailbox, the contact goes to the user who asks, not to the
        other people using the mailbox.
        """
        body = serializers.AddressBookContactCreateSerializer(data=request.data)
        body.is_valid(raise_exception=True)

        def add():
            entry, created = get_contacts_client(request).add_contact(
                body.validated_data["email"], body.validated_data["name"].strip()
            )
            return Response(
                serializers.AddressBookEntrySerializer(entry).data,
                status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
            )

        return _relay(add)
