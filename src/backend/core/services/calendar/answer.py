"""Record an attendee's answer in a calendar event."""

from enum import StrEnum

from core.services.calendar.attendees import attendee_key, attendees_of, partstat_of


class AnswerRefusal(StrEnum):
    """Each value tells the attendee why Messages cannot save the answer."""

    NOT_INVITED = "The event in the calendar does not invite this mailbox."
    OTHER_ORGANIZER = (
        "The calendar has another event with the same identifier, "
        "from another organizer."
    )
    CANCELLED = "The organizer cancelled this event."
    SEVERAL_EVENTS = "The invitation contains several events."
    DUPLICATE_DATE = "The invitation contains duplicate occurrences."
    NO_SERIES = "The calendar has only some dates of this event."
    SEVERAL_DATES = (
        "The invitation is for several dates. Answer each date in the calendar."
    )
    NO_DATE = (
        "The calendar has the series but not this date. Answer it in the calendar."
    )
    AMBIGUOUS_DATE = "The calendar contains duplicate occurrences."
    SCHEDULE_CONFLICT = (
        "The event in the calendar has a different time or recurrence. "
        "Answer it in the calendar."
    )


def _components(cal, name):
    return [c for c in cal.subcomponents if c.name == name]


def _master(events):
    """Return the event without a RECURRENCE-ID, or None for exceptions only."""
    return next((e for e in events if "RECURRENCE-ID" not in e), None)


# Calendars sets these limits in CalendarSanitizerPlugin::DEFAULT_RRULE_CAPS.
_CALENDARS_LIMITS = {
    "DAILY": 7300,
    "WEEKLY": 2600,
    "MONTHLY": 600,
    "YEARLY": 100,
    "HOURLY": 720,
}


def _keep_recurrence_limit(cal, stored):
    """Copy the default COUNT from Calendars to a series with no end date.

    A different COUNT can indicate a change to the schedule.
    """
    master = _master(_components(cal, "VEVENT"))
    current = _master(_components(stored, "VEVENT"))
    if master is None or current is None:
        return
    rule = master.get("RRULE")
    if not isinstance(rule, dict) or "COUNT" in rule or "UNTIL" in rule:
        return
    match current.get("RRULE"):
        case {"FREQ": [freq], "COUNT": [count]} if count == _CALENDARS_LIMITS.get(freq):
            rule["COUNT"] = [count]


def _same_schedule(incoming, stored):
    return (
        incoming.start == stored.start
        and incoming.end == stored.end
        and incoming.rrules == stored.rrules
        and set(incoming.exdates) == set(stored.exdates)
        and set(incoming.rdates) == set(stored.rdates)
    )


def _is_cancelled(vevent):
    """Return True if the event has STATUS=CANCELLED."""
    return str(vevent.get("STATUS") or "").upper() == "CANCELLED"


def follows_series(event, identity, previous):
    """Return True if the series answer applies to this date.

    A change of time can create an exception. The calendar cannot show
    if the attendee gave the same answer for that date separately.
    Treat only a different answer as a decision for that date.
    """
    return not _is_cancelled(event) and partstat_of(event, identity) in (
        "NEEDS-ACTION",
        previous,
    )


def set_answer(events, identity, partstat):
    """Set PARTSTAT in place and remove the attendee's RSVP flag.

    Apply a series answer to active dates with no answer or with the
    previous series answer. Keep different answers for individual dates.

    Return False if the target is missing, cancelled or does not invite
    the attendee. Return True even if the answer stays the same.
    """
    if not events:
        return False
    master = _master(events)
    target = master if master is not None else events[0]
    previous = partstat_of(target, identity)
    if previous is None or _is_cancelled(target):
        return False
    for event in events:
        if event is not target and not follows_series(event, identity, previous):
            continue
        for attendee in attendees_of(event, identity):
            attendee.params["PARTSTAT"] = partstat
            attendee.params.pop("RSVP", None)
    return True


def _date_of(event):
    """Return the original date and TZID, or None for the master.

    Keep the exact RECURRENCE-ID. Different time zone rules can make
    two dates appear to start at the same instant.
    """
    if "RECURRENCE-ID" not in event:
        return None
    recurrence_id = event["RECURRENCE-ID"]
    return recurrence_id.to_ical(), recurrence_id.params.get("TZID")


def _range_of(event):
    """Return the RANGE that specifies which later dates the exception affects."""
    if "RECURRENCE-ID" not in event:
        return None
    return event["RECURRENCE-ID"].params.get("RANGE")


def _events_by_date(events):
    return {_date_of(event): event for event in events}


def check_invitation(invitation):
    """Return an AnswerRefusal if the invitation has no clear target.

    Reject different UIDs and duplicate dates. Treat a missing UID as
    an empty value. Use the master if present. Otherwise, require one
    exception. Reject a cancelled target. Return None on success.
    """
    vevents = _components(invitation, "VEVENT")
    if len({str(v.get("UID") or "") for v in vevents}) > 1:
        return AnswerRefusal.SEVERAL_EVENTS
    by_date = _events_by_date(vevents)
    if len(by_date) != len(vevents):
        return AnswerRefusal.DUPLICATE_DATE
    master = by_date.get(None)
    if master is None and len(vevents) != 1:
        return AnswerRefusal.SEVERAL_DATES
    if _is_cancelled(master if master is not None else vevents[0]):
        return AnswerRefusal.CANCELLED
    return None


def merge_answer(stored, invitation, identity, partstat):
    """Apply the answer to the stored event or return an AnswerRefusal.

    Require the same organizer for all entries. For a series answer,
    compare only the schedules of the two masters. For an answer to
    one date, check and answer only the matching exception.

    Clear scheduling parameters that can suppress or force a reply.
    Return None on success. A refusal leaves the stored copy unchanged.
    The invitation can change during the schedule check.
    """
    vevents = _components(invitation, "VEVENT")
    events = _components(stored, "VEVENT")
    master = _master(vevents)

    reason = check_invitation(invitation)
    if reason:
        return reason
    organizers = {attendee_key(e.get("ORGANIZER")) for e in vevents + events}
    if len(organizers) != 1 or "" in organizers:
        return AnswerRefusal.OTHER_ORGANIZER
    stored_by_date = _events_by_date(events)
    if len(stored_by_date) != len(events):
        return AnswerRefusal.AMBIGUOUS_DATE
    target = stored_by_date.get(None)
    if target is not None and _is_cancelled(target):
        return AnswerRefusal.CANCELLED

    incoming = master if master is not None else vevents[0]
    if master is None:
        target = stored_by_date.get(_date_of(incoming))
        if target is None or _range_of(target) != _range_of(incoming):
            return AnswerRefusal.NO_DATE
        if _is_cancelled(target):
            return AnswerRefusal.CANCELLED
    elif target is None:
        return AnswerRefusal.NO_SERIES

    _keep_recurrence_limit(invitation, stored)
    if not _same_schedule(incoming, target):
        return AnswerRefusal.SCHEDULE_CONFLICT
    if master is None:
        events = [target]
    else:
        cancelled = {_date_of(e) for e in vevents if _is_cancelled(e)}
        events = [e for e in events if _date_of(e) not in cancelled]
    if not set_answer(events, identity, partstat):
        return AnswerRefusal.NOT_INVITED

    for event in _components(stored, "VEVENT"):
        organizer = event.get("ORGANIZER")
        if (
            organizer is not None
            and organizer.params.get("SCHEDULE-AGENT", "").upper() == "CLIENT"
        ):
            organizer.params.pop("SCHEDULE-AGENT")
        for prop in (organizer, *attendees_of(event, identity)):
            if prop is not None:
                prop.params.pop("SCHEDULE-FORCE-SEND", None)
    return None
