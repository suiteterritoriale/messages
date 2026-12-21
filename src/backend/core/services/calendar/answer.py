"""Record an attendee's answer in a calendar event."""

from copy import deepcopy
from enum import StrEnum

from core.services.calendar.attendees import attendee_key, attendees_of, partstat_of
from core.services.calendar.recurrence import find_occurrence, recurrence_key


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
        "The invitation and the calendar show different times or recurrence rules. "
        "Check the schedule with the organizer before you answer."
    )
    DATE_CONFLICT = (
        "Messages cannot confirm the schedule for one date. "
        "Check the time and answer in the calendar."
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


def _sequence(vevent):
    try:
        return int(vevent.get("SEQUENCE", 0))
    except (TypeError, ValueError):
        return 0


def _is_cancelled(vevent):
    """Return True if the event has STATUS=CANCELLED."""
    return str(vevent.get("STATUS") or "").upper() == "CANCELLED"


def set_schedule_agent_client(cal):
    """Set SCHEDULE-AGENT=CLIENT on each organizer to suppress replies.

    Use this setting for personal imports and the first of two PUTs.
    Remove it before the final PUT so the server can send the RSVP.
    """
    for event in cal.walk("VEVENT"):
        organizer = event.get("ORGANIZER")
        if organizer is not None:
            organizer.params["SCHEDULE-AGENT"] = "CLIENT"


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


def _updates(events, previous):
    """Return new events and events with a higher SEQUENCE.

    An exception can change without a change to the master.
    """
    return {
        date: event
        for date, event in events.items()
        if date not in previous or _sequence(event) > _sequence(previous[date])
    }


def _keep_answer(target, source, identity):
    """Copy the attendee's PARTSTAT and RSVP from source to target.

    Use the first matching entry in each event. Remove a parameter
    from the target if the source omits it.
    """
    sources = attendees_of(source, identity)
    targets = attendees_of(target, identity)
    if not sources or not targets:
        return
    for name in ("PARTSTAT", "RSVP"):
        if name in sources[0].params:
            targets[0].params[name] = sources[0].params[name]
        else:
            targets[0].params.pop(name, None)


def _preserve_local_state(event, previous, master, identity):
    """Keep local alarms and the attendee's previous answer.

    Use the series alarms for a new active date. Keep the answer
    when the time changes. Do not copy the answer if the organizer
    cancels or restores the date.
    """
    if previous is not None:
        alarms = _components(previous, "VALARM")
    elif master is not None and not _is_cancelled(event):
        alarms = _components(master, "VALARM")
    else:
        alarms = []
    event.subcomponents = [c for c in event.subcomponents if c.name != "VALARM"] + [
        deepcopy(alarm) for alarm in alarms
    ]
    if previous is not None and _is_cancelled(previous) == _is_cancelled(event):
        _keep_answer(event, previous, identity)


def _can_update_dates(stored_by_date, updates):
    """Check that each update affects one date and creates no duplicate."""
    # A date in UTC can also have an entry in local time.
    dates = [
        recurrence_key(event["RECURRENCE-ID"].dt)
        for date, event in (stored_by_date | updates).items()
        if date is not None
    ]
    if len(set(dates)) != len(dates):
        return False
    for date, event in updates.items():
        previous = stored_by_date.get(date)
        recurrence_id = event["RECURRENCE-ID"]
        if "RANGE" in recurrence_id.params:
            return False
        if previous is None:
            if find_occurrence(stored_by_date[None], recurrence_id.dt) is None:
                return False
        elif "RANGE" in previous["RECURRENCE-ID"].params:
            return False
    return True


def _apply_update(stored, invitation, stored_by_date, identity, *, replace_all):
    """Select the schedule for each date before applying the answer.

    A new master can change time zones or the recurrence rule. Require
    each stored exception at the same or a higher SEQUENCE in that case.

    If the master stays in place, keep dates that the invitation omits.
    If the invitation has an older exception, keep the stored version
    only if the schedule and RANGE agree. A change to RANGE can affect
    later dates.
    """
    stored_master = stored_by_date.get(None)
    incoming_by_date = _events_by_date(_components(invitation, "VEVENT"))
    if replace_all and stored_by_date.keys() - incoming_by_date.keys():
        return AnswerRefusal.DATE_CONFLICT

    updates = _updates(incoming_by_date, stored_by_date)
    for date in incoming_by_date.keys() - updates.keys():
        vevent = incoming_by_date[date]
        old = stored_by_date[date]
        if (
            (replace_all and _sequence(vevent) < _sequence(old))
            or not _same_schedule(vevent, old)
            or _range_of(vevent) != _range_of(old)
        ):
            return AnswerRefusal.DATE_CONFLICT

    if replace_all:
        updates = incoming_by_date
    elif not updates:
        return None
    elif (
        _sequence(incoming_by_date[None]) < _sequence(stored_master)
        or {z.to_ical() for z in _components(stored, "VTIMEZONE")}
        != {z.to_ical() for z in _components(invitation, "VTIMEZONE")}
        or not _can_update_dates(stored_by_date, updates)
    ):
        return AnswerRefusal.DATE_CONFLICT

    for date, event in updates.items():
        _preserve_local_state(event, stored_by_date.get(date), stored_master, identity)
    selected = updates if replace_all else stored_by_date | updates
    stored.subcomponents = (
        _components(invitation if replace_all else stored, "VTIMEZONE")
        + [c for c in stored.subcomponents if c.name not in ("VTIMEZONE", "VEVENT")]
        + list(selected.values())
    )
    return None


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
    """Apply the invitation and answer to the stored calendar copy.

    Use an invitation that already contains the attendee's answer.
    Require the same organizer for all entries. A newer master replaces
    the series and its time zones. Exceptions can change independently.
    If the invitation contains only one exception, update its schedule
    only if the calendar copy contains only that exception.

    Use the previous answers in the calendar to select the dates for
    the series answer. Clear settings that can suppress or force a reply.

    Return None on success. On refusal, return an AnswerRefusal and
    leave the stored copy unchanged. The invitation can change.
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

    newer = _sequence(incoming) > _sequence(target)
    if newer and master is None and len(events) != 1:
        return AnswerRefusal.DATE_CONFLICT
    if not newer:
        # Calendars increases SEQUENCE for an RSVP. The next update from
        # the organizer can have the same SEQUENCE. Messages cannot tell
        # which version is newer. If the schedules agree, Messages
        # keeps the location and other details from the calendar.
        _keep_recurrence_limit(invitation, stored)
        if not _same_schedule(incoming, target):
            return AnswerRefusal.SCHEDULE_CONFLICT
    if newer or len(vevents) > 1:
        if not attendees_of(incoming if newer else target, identity):
            return AnswerRefusal.NOT_INVITED
        reason = _apply_update(
            stored, invitation, stored_by_date, identity, replace_all=newer
        )
        if reason:
            return reason
        events = _components(stored, "VEVENT")
    elif master is None:
        events = [target]
    if master is not None:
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


def prepare_reply(merged, old, identity):
    """Return the copy for the first of two PUTs, or None for one PUT.

    Use one PUT if there are no new dates or higher SEQUENCE values.
    An update to a single event without EXDATE also takes one PUT.
    For that update, set SCHEDULE-FORCE-SEND if the answer stays the same.

    Use two PUTs for a series update with exceptions or EXDATE.
    SabreDAV can omit a forced reply or repeat answers for other dates.
    It can also send a decline for a new EXDATE.

    Save the schedule first and suppress the reply. For a new master,
    set the series and all dates that follow it to NEEDS-ACTION.
    This lets the attendee change the answer on a retry. If only some
    dates change, keep the old answers for the series and other dates.
    The second PUT lets SabreDAV send one reply for the changes.
    """
    old_by_date = _events_by_date(_components(old, "VEVENT"))
    events = _events_by_date(_components(merged, "VEVENT"))
    updates = _updates(events, old_by_date)
    if not updates:
        return None
    date, event = next(iter(updates.items()))
    if len(events) == 1 and "EXDATE" not in event:
        if partstat_of(event, identity) == partstat_of(old_by_date[date], identity):
            event["ORGANIZER"].params["SCHEDULE-FORCE-SEND"] = "REPLY"
        return None

    master = events.get(None)
    if master is None:
        return None
    before = partstat_of(old_by_date[None], identity)
    answer = partstat_of(master, identity)
    held = deepcopy(merged)
    for event in _components(held, "VEVENT"):
        date = _date_of(event)
        previous = old_by_date.get(date)
        if None not in updates and date not in updates:
            _keep_answer(event, previous, identity)
            continue
        if _is_cancelled(event) or partstat_of(event, identity) != answer:
            continue
        # An answer for one date can be the same as the new series answer.
        if (
            previous is not None
            and before != answer
            and partstat_of(previous, identity) == answer
        ):
            continue
        for attendee in attendees_of(event, identity):
            attendee.params["PARTSTAT"] = "NEEDS-ACTION"
    set_schedule_agent_client(held)
    return held


def _participation(event, identity):
    """Return the attendee's distinct answers and scheduling parameters.

    Use a set because Calendars can combine duplicate attendee entries.
    """
    return {
        (
            str(a.params.get("PARTSTAT", "NEEDS-ACTION")).upper(),
            str(a.params.get("RSVP", "FALSE")).upper(),
            a.params.get("SCHEDULE-AGENT"),
            a.params.get("SCHEDULE-FORCE-SEND"),
        )
        for a in attendees_of(event, identity)
    }


def _can_finish_reply(current, expected, identity):
    """Check that the event still permits the planned reply."""
    organizer = current.get("ORGANIZER")
    if (
        current.get("UID") != expected.get("UID")
        or attendee_key(organizer) != attendee_key(expected["ORGANIZER"])
        or organizer.params.get("SCHEDULE-AGENT") != "CLIENT"
        or "SCHEDULE-FORCE-SEND" in organizer.params
        or _participation(current, identity) != _participation(expected, identity)
    ):
        return False
    return (
        _sequence(current) == _sequence(expected)
        and _is_cancelled(current) == _is_cancelled(expected)
        and _range_of(current) == _range_of(expected)
        and _same_schedule(current, expected)
    )


def finish_reply(current, held, answer, identity):
    """Apply the final RSVP to the server copy in place and return True.

    Keep unrelated changes, including reminders and locations.
    Check all dates for duplicates and changes to the event identity,
    schedule, revision, cancellation status or participation.
    If a check fails, return False without changing the server copy.
    """
    _keep_recurrence_limit(held, current)
    expected = _events_by_date(_components(held, "VEVENT"))
    entries = _components(current, "VEVENT")
    events = _events_by_date(entries)
    if len(events) != len(entries):
        return False
    if events.keys() != expected.keys():
        return False
    if not all(
        _can_finish_reply(event, expected[date], identity)
        for date, event in events.items()
    ):
        return False

    replies = _events_by_date(_components(answer, "VEVENT"))
    for date, event in events.items():
        reply = replies[date]
        if _participation(reply, identity) != _participation(expected[date], identity):
            _keep_answer(event, reply, identity)
        agent = reply["ORGANIZER"].params.get("SCHEDULE-AGENT")
        if agent is None:
            event["ORGANIZER"].params.pop("SCHEDULE-AGENT")
        else:
            event["ORGANIZER"].params["SCHEDULE-AGENT"] = agent
    return True
