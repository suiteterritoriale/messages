"""Tests for the parse of an ICS that an email can have written."""
# pylint: disable=missing-function-docstring

import threading
from datetime import timedelta
from unittest import mock

import pytest
from icalendar import Calendar as ICalendar
from icalendar.timezone import tzp

from core.services.calendar.untrusted_ics import (
    UnsafeTimeZoneError,
    parse_ics,
    parse_untrusted_ics,
)

# A wrong definition of a Windows name. Outlook uses these names.
POISON = (
    "BEGIN:VTIMEZONE\r\nTZID:Romance Standard Time\r\n"
    "BEGIN:STANDARD\r\nDTSTART:16010101T000000\r\n"
    "TZOFFSETFROM:-2300\r\nTZOFFSETTO:-2300\r\nEND:STANDARD\r\n"
    "END:VTIMEZONE\r\n"
)


def _reply(vtimezone=""):
    return (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "METHOD:REPLY\r\n" + vtimezone + "BEGIN:VEVENT\r\nUID:u@example.com\r\n"
        "RECURRENCE-ID;TZID=Romance Standard Time:20260106T100000\r\n"
        "ATTENDEE;PARTSTAT=DECLINED:mailto:attendee@example.com\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )


def _offset(cal):
    (event,) = cal.walk("VEVENT")
    return event["RECURRENCE-ID"].dt.utcoffset()


def test_time_zone_of_another_parse_is_not_used():
    tzp.use_default()
    assert _offset(ICalendar.from_ical(_reply(POISON))) == timedelta(hours=-23)

    assert _offset(parse_untrusted_ics(_reply())) == timedelta(hours=1)


def test_time_zone_of_the_email_is_not_used_or_kept():
    # A folded line still starts a VTIMEZONE for the parser.
    folded = POISON.replace("BEGIN:VTIMEZONE", "BEGIN:VTIME\r\n ZONE")

    assert _offset(parse_untrusted_ics(_reply(folded))) == timedelta(hours=1)
    assert _offset(ICalendar.from_ical(_reply())) == timedelta(hours=1)


def test_end_of_a_time_zone_without_its_begin_is_not_kept():
    # The parser keeps a time zone at END:VTIMEZONE, whatever the BEGIN is.
    stray = POISON.replace("BEGIN:VTIMEZONE", "BEGIN:X-ZONE")

    with pytest.raises(ValueError):
        parse_untrusted_ics(_reply(stray))

    assert _offset(ICalendar.from_ical(_reply())) == timedelta(hours=1)


def test_each_calendar_is_read_with_its_own_time_zone():
    own = POISON.replace("-2300", "+0200")

    first = parse_ics(_reply(POISON))
    second = parse_ics(_reply(own))

    assert _offset(first) == timedelta(hours=-23)
    assert _offset(second) == timedelta(hours=2)
    assert _offset(parse_ics(_reply())) == timedelta(hours=1)


@pytest.mark.parametrize("other_parse", [parse_ics, parse_untrusted_ics])
def test_parse_in_another_thread_does_not_change_the_time_zones(other_parse):
    own = _reply(POISON.replace("-2300", "+0200"))
    other = _reply(POISON)
    keep = tzp.cache_timezone_component
    others = []
    thread = threading.Thread(target=lambda: others.append(other_parse(other)))

    def keep_then_parse_in_the_thread(component):
        keep(component)
        if thread.ident is None:
            thread.start()
            # The other parse must wait for the end of this one.
            thread.join(timeout=0.3)

    with mock.patch.object(
        tzp, "cache_timezone_component", keep_then_parse_in_the_thread
    ):
        cal = parse_ics(own)
        thread.join()

    assert _offset(cal) == timedelta(hours=2)
    expected = -23 if other_parse is parse_ics else 1
    assert _offset(others[0]) == timedelta(hours=expected)


def _zone_with(rrule):
    return POISON.replace(
        "END:STANDARD\r\n",
        f"RRULE:{rrule}\r\nEND:STANDARD\r\n"
        "BEGIN:DAYLIGHT\r\nDTSTART:16010401T000000\r\n"
        "TZOFFSETFROM:-2300\r\nTZOFFSETTO:-2300\r\nEND:DAYLIGHT\r\n",
    )


@pytest.mark.parametrize(
    "rrule",
    [
        "FREQ=SECONDLY",
        "FREQ=SECONDLY;UNTIL=20370101T000000Z",
        "FREQ=DAILY;INTERVAL=0",
        "FREQ=YEARLY;INTERVAL=0",
        "FREQ=YEARLY;BYDAY=MO,TU,WE,TH,FR,SA,SU;BYHOUR=1,2",
        "FREQ=YEARLY;BYMINUTE=1,2",
        "FREQ=YEARLY;BYSECOND=1,2",
    ],
)
def test_time_zone_that_does_not_repeat_each_year_is_refused(rrule):
    with pytest.raises(UnsafeTimeZoneError):
        parse_ics(_reply(_zone_with(rrule)))


def test_bad_definition_of_a_known_time_zone_is_refused():
    # icalendar does not read it, but other readers of the calendar can.
    zone = _zone_with("FREQ=SECONDLY").replace("Romance Standard Time", "Europe/Paris")

    with pytest.raises(UnsafeTimeZoneError):
        parse_ics(_reply(zone))


@pytest.mark.parametrize(
    "rrule",
    [
        "FREQ=YEARLY;INTERVAL=1;BYDAY=-1SU;BYMONTH=10",
        "FREQ=YEARLY;WKST=MO;BYDAY=1SU;BYMONTH=11;BYHOUR=2;BYMINUTE=0",
        "freq=yearly;until=20370329T010000Z;bymonth=3;bymonthday=8,9,10,11,12,13,14;byday=su",
    ],
)
def test_time_zone_that_repeats_each_year_is_kept(rrule):
    assert _offset(parse_ics(_reply(_zone_with(rrule)))) == timedelta(hours=-23)
