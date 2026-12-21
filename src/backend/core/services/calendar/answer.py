"""Messages records the answer of an attendee in a calendar event."""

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
    """The master has no RECURRENCE-ID. Some invitations contain only exceptions."""
    return next((e for e in events if "RECURRENCE-ID" not in e), None)


# Calendars sets these limits in CalendarSanitizerPlugin::DEFAULT_RRULE_CAPS.
_CALENDARS_LIMITS = {
    "DAILY": 7300,
    "WEEKLY": 2600,
    "MONTHLY": 600,
    "YEARLY": 100,
    "HOURLY": 720,
}


def keep_recurrence_limit(cal, stored):
    """Calendars can add COUNT to a series without an end date.

    Messages uses this COUNT only if the value is the limit for the
    recurrence frequency. A different value can show that the organizer
    changed the schedule.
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


def is_cancelled(vevent):
    """The result is True if the event has STATUS=CANCELLED."""
    return str(vevent.get("STATUS") or "").upper() == "CANCELLED"


def follows_series(event, identity, previous):
    """The result is True if the new series answer applies to this date.

    If the organizer changes the time for one date, the calendar has
    an entry for that date. The entry does not show if the attendee
    gave an answer for this date only.

    Messages uses the new series answer for active dates with
    NEEDS-ACTION or with the previous series answer. If a date has
    a different answer, Messages keeps that answer.
    """
    return not is_cancelled(event) and partstat_of(event, identity) in (
        "NEEDS-ACTION",
        previous,
    )


def set_answer(events, identity, partstat):
    """This function sets PARTSTAT for one event, one series or one date.

    The result is False if the attendee cannot give an answer.
    """
    if not events:
        return False
    master = _master(events)
    target = master if master is not None else events[0]
    previous = partstat_of(target, identity)
    if previous is None or is_cancelled(target):
        return False
    for event in events:
        if event is not target and not follows_series(event, identity, previous):
            continue
        for attendee in attendees_of(event, identity):
            attendee.params["PARTSTAT"] = partstat
            attendee.params.pop("RSVP", None)
    return True


def _written(vevent):
    recurrence_id = vevent["RECURRENCE-ID"]
    params = recurrence_id.params
    return recurrence_id.to_ical(), params.get("TZID"), params.get("RANGE")


def _date_of(vevent):
    """The RECURRENCE-ID value and TZID identify an occurrence.

    The master has no RECURRENCE-ID. RANGE specifies which later dates
    the exception affects. It does not change the original date.
    """
    return _written(vevent)[:2] if "RECURRENCE-ID" in vevent else None


def _find_date(events, date):
    """One stored exception must match the RECURRENCE-ID, TZID and RANGE.

    Different time zone rules can make two occurrences appear to start
    at the same instant. A different RANGE can extend the answer to
    later occurrences.
    """
    written = _written(date)
    matches = [
        e
        for e in events
        if e.get("RECURRENCE-ID") is not None and _written(e) == written
    ]
    if len(matches) > 1:
        return None, AnswerRefusal.AMBIGUOUS_DATE
    if not matches:
        return None, AnswerRefusal.NO_DATE
    return matches[0], None


def check_invitation(invitation):
    """The invitation must identify one active event for the RSVP.

    All events must have the same UID, and each date only one event. The
    answer applies to the master if the invitation has one. Otherwise, the
    invitation must contain exactly one exception. A cancelled exception
    does not prevent an answer to an active series.
    """
    vevents = _components(invitation, "VEVENT")
    if len({str(v.get("UID") or "") for v in vevents}) > 1:
        return AnswerRefusal.SEVERAL_EVENTS
    dates = [_date_of(v) for v in vevents]
    if len(set(dates)) != len(dates):
        return AnswerRefusal.DUPLICATE_DATE
    master = _master(vevents)
    if master is None and len(vevents) != 1:
        return AnswerRefusal.SEVERAL_DATES
    if is_cancelled(master if master is not None else vevents[0]):
        return AnswerRefusal.CANCELLED
    return None


def merge_answer(stored, invitation, identity, partstat):
    """Messages records the answer in ``stored``.

    The function can change ``invitation``. If Messages records the
    answer, the result is None. If Messages cannot record the answer,
    the result is an ``AnswerRefusal`` and ``stored`` does not change.

    The email contains the UID. All events must have the same organizer.
    The schedule for the selected event must be the same in the email
    and in the calendar.

    For a series, ``follows_series`` selects the dates for the new answer.
    An answer for one date has no effect on other answers.

    Messages removes SCHEDULE-AGENT=CLIENT from each ORGANIZER.
    Messages removes SCHEDULE-FORCE-SEND from each ORGANIZER and
    from the ATTENDEE for this address.
    """
    vevents = _components(invitation, "VEVENT")
    events = _components(stored, "VEVENT")
    master = _master(vevents)
    stored_master = _master(events)

    reason = check_invitation(invitation)
    if reason:
        return reason
    organizers = {attendee_key(e.get("ORGANIZER")) for e in vevents + events}
    if len(organizers) != 1 or "" in organizers:
        return AnswerRefusal.OTHER_ORGANIZER
    stored_dates = [_date_of(e) for e in events]
    if len(set(stored_dates)) != len(stored_dates):
        return AnswerRefusal.AMBIGUOUS_DATE
    if stored_master is not None and is_cancelled(stored_master):
        return AnswerRefusal.CANCELLED

    incoming = master if master is not None else vevents[0]
    target = stored_master
    if master is None:
        target, reason = _find_date(events, incoming)
        if reason:
            return reason
        if is_cancelled(target):
            return AnswerRefusal.CANCELLED
    elif target is None:
        return AnswerRefusal.NO_SERIES

    keep_recurrence_limit(invitation, stored)
    if not _same_schedule(incoming, target):
        return AnswerRefusal.SCHEDULE_CONFLICT
    if master is None:
        events = [target]
    else:
        cancelled = {_date_of(e) for e in vevents if is_cancelled(e)}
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
