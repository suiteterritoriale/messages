"""Tests for the address normalization helpers of :mod:`jmap_email.addresses`."""

import pytest

from jmap_email import ascii_lower, normalize_address, normalize_domain

# Code points whose Unicode lowercase, case fold or NFKC form is ASCII. A
# literal that degraded to its ASCII look-alike would turn every test below
# into a tautology: the first test checks none did.
UNICODE_ASCII_LOOKALIKES = [
    "K",  # KELVIN SIGN, lower() -> "k"
    "İ",  # LATIN CAPITAL LETTER I WITH DOT ABOVE, lower() -> "i" + U+0307
    "ı",  # LATIN SMALL LETTER DOTLESS I, upper() -> "I"
    "ſ",  # LATIN SMALL LETTER LONG S, casefold() -> "s"
    "ﬁ",  # LATIN SMALL LIGATURE FI, NFKC -> "fi"
    "ａ",  # FULLWIDTH LATIN SMALL LETTER A, NFKC -> "a"
]


def test_lookalikes_are_really_non_ascii():
    for lookalike in UNICODE_ASCII_LOOKALIKES:
        assert not lookalike.isascii(), repr(lookalike)
    assert "K".lower() == "k"


class TestAsciiLower:
    def test_folds_ascii_uppercase(self):
        assert ascii_lower("John.DOE-1_x") == "john.doe-1_x"

    def test_leaves_non_ascii_untouched(self):
        assert ascii_lower("JOSÉ") == "josÉ"
        assert ascii_lower("ÀÉÎÕÜ") == "ÀÉÎÕÜ"

    @pytest.mark.parametrize("lookalike", UNICODE_ASCII_LOOKALIKES)
    def test_never_folds_a_lookalike_onto_ascii(self, lookalike):
        folded = ascii_lower(lookalike)
        assert folded == lookalike
        assert not folded.isascii()

    def test_str_lower_would_have_folded_the_kelvin_sign(self):
        assert "niK".lower() == "nik"
        assert ascii_lower("niK") != "nik"


class TestNormalizeDomain:
    def test_lowercases_ascii(self):
        assert normalize_domain("EXAMPLE.COM") == "example.com"

    def test_encodes_idn_to_a_label(self):
        assert normalize_domain("exemplé.example") == "xn--exempl-gva.example"

    def test_a_label_round_trips(self):
        assert normalize_domain("XN--EXEMPL-GVA.EXAMPLE") == "xn--exempl-gva.example"

    def test_uts46_maps_fullwidth_to_ascii(self):
        assert normalize_domain("ｅxample.com") == "example.com"

    def test_leaves_ascii_that_idna_would_refuse(self):
        assert normalize_domain("_dmarc.Example.com") == "_dmarc.example.com"
        assert normalize_domain("LOCALHOST") == "localhost"

    def test_keeps_the_sharp_s(self):
        """Non-transitional: ``faß.de`` is not ``fass.de``."""
        assert normalize_domain("faß.de") == "xn--fa-hia.de"

    @pytest.mark.parametrize("value", ["a..é", "é" * 64 + ".example"])
    def test_returns_undecodable_non_ascii_unchanged(self, value):
        assert normalize_domain(value) == value


class TestNormalizeAddress:
    def test_folds_both_halves(self):
        assert normalize_address("John.DOE@EXEMPLÉ.example") == (
            "john.doe@xn--exempl-gva.example"
        )

    def test_keeps_non_ascii_local_part_as_is(self):
        assert normalize_address("JOSÉ@Example.com") == "josÉ@example.com"

    @pytest.mark.parametrize("lookalike", UNICODE_ASCII_LOOKALIKES)
    def test_never_folds_a_lookalike_local_part(self, lookalike):
        assert normalize_address(f"nic{lookalike}@example.com").isascii() is False

    def test_folds_a_value_without_an_at_sign(self):
        assert normalize_address("  NOT-AN-EMAIL ") == "not-an-email"
