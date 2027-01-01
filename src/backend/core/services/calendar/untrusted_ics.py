"""Parse an ICS that an email can have written, with or without its time zones.

icalendar keeps the first VTIMEZONE that it sees for each unknown TZID, for
the life of the process. A Windows name such as ``Romance Standard Time`` is
unknown, and Outlook uses these names. One email can thus change how all the
later emails of the worker read their times, or make them hang with a rule
that repeats each second.

Use the functions of this module instead of ``Calendar.from_ical``.
"""

import threading

from icalendar import Calendar as ICalendar
from icalendar.parser import Contentlines
from icalendar.timezone import tzp

_VTIMEZONE = "VTIMEZONE"

# All the threads share the time zones that icalendar keeps. The dates of a
# parsed calendar hold their own time zone, so only the parse needs the lock.
_time_zones_lock = threading.Lock()


class UnsafeTimeZoneError(ValueError):
    """A VTIMEZONE has a rule that can take forever to expand."""


def _from_ical(text):
    """Parse ``text`` without the time zones that another parse kept."""
    with _time_zones_lock:
        tzp.use_default()
        return ICalendar.from_ical(text)


def _is_yearly(rrule):
    """Tell if a rule of a VTIMEZONE gives one time of day, in each year."""
    return (
        [str(freq).upper() for freq in rrule.get("FREQ") or []] == ["YEARLY"]
        and all(interval >= 1 for interval in rrule.get("INTERVAL") or [])
        and all(
            len(rrule.get(name) or []) <= 1
            for name in ("BYHOUR", "BYMINUTE", "BYSECOND")
        )
    )


def parse_ics(text):
    """Parse ``text`` with its own VTIMEZONE components only.

    Each date of the calendar expands the rules of its time zone. Real ones
    repeat each year. Raises UnsafeTimeZoneError for another rule, and the
    errors of ``Calendar.from_ical``.
    """
    cal = _from_ical(text)
    for zone in cal.walk(_VTIMEZONE):
        for component in zone.walk():
            rrules = component.get("RRULE") or []
            for rrule in rrules if isinstance(rrules, list) else [rrules]:
                if not _is_yearly(rrule):
                    raise UnsafeTimeZoneError("A time zone does not repeat each year.")
    return cal


def parse_untrusted_ics(text):
    """Parse ``text`` without its VTIMEZONE components.

    A TZID then resolves only from the IANA and Windows names that icalendar
    knows. An unknown TZID gives a floating time.

    Raises the errors of ``Calendar.from_ical``.
    """
    kept = []
    depth = 0
    for line in Contentlines.from_ical(text):
        if not line:
            continue
        try:
            name, _params, value = line.parts()
        except ValueError:
            if not depth:
                kept.append(line)
            continue
        name = name.upper()
        is_vtimezone = value.upper() == _VTIMEZONE
        if depth:
            # Count the components as the parser does, whatever their names.
            depth += {"BEGIN": 1, "END": -1}.get(name, 0)
        elif name == "BEGIN" and is_vtimezone:
            depth = 1
        # The parser keeps a time zone when it reads END:VTIMEZONE.
        elif not (name == "END" and is_vtimezone):
            kept.append(line)
    return _from_ical("\r\n".join(kept) + "\r\n")
