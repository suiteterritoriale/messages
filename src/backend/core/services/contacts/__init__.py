"""Contacts, the address book of La Suite (suiteterritoriale/contacts).

The address book follows the person, not the mailbox: Messages reads the one
of the user (people and groups, to suggest recipients) and adds people to it,
whatever mailbox they write from. It also tells Contacts who the user writes
to, which Contacts keeps as their other contacts. The correspondents of a
mailbox stay in Messages.
"""

from core.services.contacts.client import (
    AddressBookEntry,
    ContactsClient,
    ContactsRefusedError,
    ContactsRequestError,
    ContactsUnavailableError,
    ContactsUnknownUserError,
    GroupMembers,
    get_contacts_client,
    get_reporting_client,
    is_contacts_enabled,
    is_reporting_enabled,
)

__all__ = [
    "AddressBookEntry",
    "ContactsClient",
    "ContactsRefusedError",
    "ContactsRequestError",
    "ContactsUnavailableError",
    "ContactsUnknownUserError",
    "GroupMembers",
    "get_contacts_client",
    "get_reporting_client",
    "is_contacts_enabled",
    "is_reporting_enabled",
]
