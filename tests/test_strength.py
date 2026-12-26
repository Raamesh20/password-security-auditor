import pytest

from pwaudit.attack import humanise, simulate
from pwaudit.breach import BreachResult
from pwaudit.strength import assess, band_from_score, score_from_guesses


@pytest.mark.parametrize(
    "password", ["P@ssw0rd123!", "Qwerty12345!", "a" * 17 + "A1!", "Summer2026!"]
)
def test_predictable_passwords_are_not_strong(password):
    assert assess(password).band in {"very_weak", "weak"}


def test_long_passphrase_without_symbols_is_strong():
    assert assess("velvet-tractor-mosaic-plank-orbit").band in {"strong", "very_strong"}


def test_leaked_password_can_never_be_rated_well():
    strong = "xK9#mQ2$vL7@pR4&"
    assert assess(strong).band == "very_strong"
    leaked = assess(strong, breach=BreachResult("found", 1))
    assert (leaked.band, leaked.score) == ("leaked", 5)


def test_failed_lookup_does_not_change_the_score():
    assert assess("password", breach=BreachResult("unknown")) == assess("password")


def test_context_words_lower_the_score():
    assert (
        assess("mayalim-northwork", ["mayalim", "northwork"]).score
        < assess("mayalim-northwork").score
    )


def test_context_does_not_carry_over_between_calls():
    before = assess("zorblaxian")
    assess("zorblaxian", ["zorblaxian"])
    assert assess("zorblaxian") == before


def test_recent_year_is_recognised():
    assert "year" in {s.kind for s in assess("Kq7xw2026").segments}


def test_score_rises_with_guesses():
    scores = [score_from_guesses(g / 2) for g in range(0, 60)]
    assert scores == sorted(scores) and scores[0] == 0 and scores[-1] == 100
    assert band_from_score(100) == "very_strong"


@pytest.mark.parametrize("password", ["", "x" * 5000, "пароль密码🔑", " ", "\x00\n"])
def test_unusual_input_is_handled(password):
    assert 0 <= assess(password).score <= 100


def test_slow_hashes_take_longer_than_fast_ones():
    seconds = {row["id"]: row["seconds"] for row in simulate(12)}
    assert (
        seconds["online"] > seconds["bcrypt"] > seconds["sha256"] > seconds["md5"] > seconds["ntlm"]
    )


def test_more_cards_do_not_beat_a_login_limit():
    one, many = ({r["id"]: r["seconds"] for r in simulate(12, n)} for n in (1, 10))
    assert many["md5"] == pytest.approx(one["md5"] / 10)
    assert many["online"] == one["online"]


@pytest.mark.parametrize(
    ("seconds", "text"),
    [
        (0.2, "Instantly"),
        (1, "1 second"),
        (125, "2 minutes"),
        (86400 * 400, "1 year"),
        (86400 * 365.25 * 5000, "5 thousand years"),
        (1e300, "Over a billion years"),
    ],
)
def test_humanise(seconds, text):
    assert humanise(seconds) == text
