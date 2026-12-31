# Contacts integration

Messages can work with [Contacts](https://github.com/suiteterritoriale/contacts),
the address book of La Suite. This document describes what Messages asks
Contacts, how it authenticates, and how it behaves when Contacts is
unavailable. The settings are listed in [env.md](env.md#contacts).

## Two kinds of addresses

- **The address book of the user**, kept by Contacts: their personal contacts,
  those of their organization, and groups. It follows the person, whatever
  mailbox they write from. Two people using the same shared mailbox each see
  their own address book.
- **The correspondents of a mailbox**, kept by Messages (the `Correspondent` model):
  every address the mailbox received mail from or wrote to. They are shared
  by everyone using the mailbox, and stay in Messages.

Messages never copies one into the other. Whether an address is in the address
book is known by asking Contacts, comparing addresses.

## What Messages asks Contacts

All calls go through the backend: the frontend never calls Contacts, and never
holds a Contacts credential.

| Messages endpoint | Contacts endpoint | Purpose |
|-------------------|-------------------|---------|
| `GET /api/v1.0/address-book/search/?q=` | `GET /external_api/v1.0/search/` | People and groups matching what the user types in a recipient field. |
| `GET /api/v1.0/address-book/groups/{id}/members/` | `GET /external_api/v1.0/groups/{id}/members/` | The members of a group picked as recipient. |
| `GET /api/v1.0/address-book/contacts/?email=` | `GET /external_api/v1.0/search/` | The contact holding an address, if any: Contacts looks up no address, so its search finds it and Messages keeps the card holding it exactly. An address Contacts only collected is not a contact. |
| `POST /api/v1.0/address-book/contacts/` | `POST /external_api/v1.0/contacts/` | "Add to contacts" on an address. |
| (a worker, once a message is sent) | `POST /external_api/v1.0/interactions/` | Who the user wrote to: see [Other contacts](#other-contacts). |

Messages never writes to a group, and sends nothing about the mailboxes.

## Recipient suggestions

The recipient field keeps offering the correspondents of the mailbox written
from, searched in the browser as the user types. From two characters on, and
once the user pauses, the address book is searched too. Nothing is suggested
below two characters, as the correspondents of the mailbox, listed alone,
would change names once the address book is searched; without Contacts, they
are suggested from the first character. The people and groups of the address
book are listed with the correspondents of the mailbox: those whose name or
address starts with what is typed first, then those with a word starting
with it, then the others, each in alphabetical order of their name, else
their address. An address is never listed twice: its entry of the address
book is the one listed.

A person of the address book is listed once for each of their addresses
matching what is typed along with their name: every address when the name
matches, only `bob@perso.example` when `perso` is typed. Contacts also finds
people by what Messages does not see, such as their company: a person
matching through none of their addresses is listed with all of them. The
preferred address comes first among those matching as well. The members of a
group are written to at their preferred address.

The address book answers through the server, later than the mailbox's
correspondents are found. The first search waits for it, telling the user
so, rather than changing the list under their eyes. Once it answered, typing
on narrows what is listed, from both sources, while the address book is
searched again: nothing disappears in the meantime. When Contacts takes
longer than a short delay on the first search, or failed, the mailbox's
correspondents are listed first instead, and stay first until the field is
cleared, what Contacts finds going after them. Clearing the field starts
over: the next search waits again.

When the list changes without the user typing, the highlight stays on its
suggestion, or goes away with it: Enter and Tab never pick another one than
the one the user saw highlighted.

The name a suggestion shows goes with the recipient picked from it, in the
`recipientNames` of the draft. It only names a correspondent the mailbox has
no real name for yet: the name the mailbox already uses is never replaced,
and is the one sent in the headers. A name that only repeats the address,
as Contacts gives the people it has no name for, is no name: the suggestion
shows the address alone, and the recipient stays unnamed.

## Groups

A group of the address book is offered among the suggestions, with the
number of its members. Picking it adds its members to the field, never the
group itself, so sending the message asks nothing of Contacts. The members
show up in the field: the user is only told when some could not be added,
having no address, or past `MAX_RECIPIENTS_PER_MESSAGE`. Otherwise, screen
readers are told how many were added. Each member comes with their name, as
a person picked from the address book does.

Until the members come, the message cannot be sent, from any of the
composer's send buttons. When Contacts takes a moment, the group shows in
the field as a chip with a spinner, which gives the members up. A group
picked again meanwhile is fetched once, and the members still on their way
when the composer closes are given up.

Past `VISIBLE_RECIPIENTS_WARNING_THRESHOLD` addresses in To and Cc, which
every recipient sees, the composer suggests moving them to Bcc, whatever
brought them there: a group, a pasted list, addresses typed one by one.
Nothing moves without the user.

## The address book from a thread

The popover of an address in a thread looks the address up in the address
book of the user when it opens, when Contacts is configured, except on the
user's own address. It then shows the name of the contact holding it, rather
than the one the mailbox knows it by, and its top right corner offers:

- **Add to contacts**, for an address the address book does not hold: the
  address goes to the personal contacts of whoever adds it, whatever mailbox
  the thread belongs to, under the name they choose. The name is prefilled
  with the one the mailbox knows the address by, unless that name is only
  made of the address.
- **In your contacts**, for an address the address book holds, and
  **View contact card** when `CONTACTS_FRONTEND_URL` is set: its full card, in
  a new tab of the browser, the system one from the mobile app. A contact is
  edited there, Messages editing none.

Nothing of the contact is shown for a sender that is forged, unverified or
signed with a weak key: it would vouch for whoever wrote the message.

## Other contacts

Once a user sends a message, a worker tells Contacts who they wrote to: the
addresses in To and Cc, with the name the mailbox knows each by, if it is
a real one: Contacts keeps the first name it gets. Never those in Bcc, nor
the mailbox the message was sent from. Contacts ranks these
people higher among the user's suggestions, and keeps the addresses the
user has no contact for as their "other contacts", which the address book
search then returns too. The report goes to the address book of the user
who sent, whatever mailbox they sent from. Messages sent without a user
(`/submit/`, automatic replies) are not reported, and neither are received
ones.

Reports need a Contacts channel holding `interactions:write`
(`CONTACTS_CHANNEL_ID`, `CONTACTS_CHANNEL_API_KEY`): the worker has no
session to take a token from. Without one, nothing is reported. While
Contacts is unavailable, a report is tried again 1, 5 and 25 minutes later,
then dropped. A report Contacts refuses is dropped at once, such as the one of
a user it does not know (see [Users who never came to
Contacts](#users-who-never-came-to-contacts)).

### The messages sent before

Reports leave out the messages sent before Messages made them, those of an
imported mailbox, and those dropped while Contacts was down. A command gives
Contacts the whole history of each user:

```bash
python manage.py backfill_contacts --dry-run    # the volumes, without any call
python manage.py backfill_contacts [--user EMAIL] [--limit N]
```

For each address, Messages sends the number of messages, the date of the last
one, and the date and number of people of those of the last 12 months. Contacts
computes the score, and keeps the higher of its own and this one, never the
sum. So the command can be run again at any time, after an interruption or a
new import, and Messages keeps no trace of it. An address the user removed from
their other contacts comes back, though.

The command leaves out the users who never logged in to Messages, known by
their email only: without their `sub`, the history could go to someone else.
Run it again once they have logged in.

Each message goes to the address book of one user at most:

| Sent message | Address book |
| --- | --- |
| With a known sender, from any mailbox | the one of this sender |
| Imported into the mailbox that has the address of the user, if they have access to it | the one of this user |
| Neither sender nor channel, dated before 2026-03-16, in that same mailbox | the one of this user |
| Imported into a shared mailbox | none: nobody knows who sent it |
| Sent through `/submit/`, automatic reply | none |

2026-03-16 is the release of automatic replies: nothing tells them from the
messages imported before imports kept a trace of their channel. Are also left
out: spam, the addresses hidden from the suggestions of the mailbox, and the
messages sent from Messages less than an hour ago, whose own report may still
come.

The command stops when Contacts refuses the channel, or fails for three users in
a row. Its failures do not count as those of the recipient field (see [When
Contacts is unavailable](#when-contacts-is-unavailable)).

### Users who never came to Contacts

Contacts refuses the reports of a user it does not know, unless the channel also
holds `interactions:create_user`. It then creates their account from their `sub`
and their email, and completes it at their first visit.

Before granting this scope, check that Messages and Contacts get the same `sub`
for the same person: otherwise their first login to Contacts may be refused. See
the documentation of the external API of Contacts.

## Authentication

Messages calls Contacts as the user: it forwards the access token of their
session, which Contacts introspects, and Contacts answers with what this user
sees there. This requires `OIDC_STORE_ACCESS_TOKEN` (and
`OIDC_STORE_REFRESH_TOKEN` past the first token), and the Messages client id in
the `OIDC_RS_ALLOWED_AUDIENCES` of Contacts. The session may still trust a
token Contacts already finds expired: on a `401`, Messages refreshes the token
once and retries. A token that cannot be refreshed leaves the address book out
of the suggestions: it never logs the user out.

The identity provider may revoke a refresh token once used. So one request at
a time refreshes the tokens of a session, the others taking what it got, and
they are stored at once, whatever Contacts answers next.

Contacts creates the account of a user it does not know on their first call
only with `OIDC_RS_CREATE_USER`. Without it, a user who never opened Contacts
gets only the mailbox's own suggestions.

Reports alone go through a channel, from a worker: Messages authenticates as
itself (`X-Channel-Id` and `X-API-Key` headers) and names the user in the body,
by their email (`on_behalf_of`) and their `sub`: an address in the URL would end
up in access logs. Contacts accepts a channel on `/interactions/` and
`/interactions/history/` only.

## When Contacts is unavailable

Contacts is never needed to write or send a message. When it is off,
unreachable, failing or refusing Messages, the address book endpoints answer
`503` and the recipient field keeps offering the mailbox's own
correspondents.

- Each call times out after `CONTACTS_TIMEOUT` seconds.
- Once calls keep failing (timeouts, connection errors, `5xx`), Contacts is
  left alone for `CONTACTS_UNAVAILABLE_COOLDOWN` seconds, so that the
  recipient field does not wait for it on every keystroke. A refused token or
  channel (`401`, `403`) or a throttled user (`429`) only affects that call.
- What the user types never reaches the logs: failures are logged by kind and
  status code, without the URL.
