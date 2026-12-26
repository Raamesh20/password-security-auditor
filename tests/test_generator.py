import math

import pytest

from pwaudit import generator


def test_uses_every_chosen_kind_and_nothing_else():
    for _ in range(200):
        value, _ = generator.generate_password(8, symbols=False)
        assert len(value) == 8 and value.isalnum()
        assert any(map(str.islower, value)) and any(map(str.isupper, value))
        assert any(map(str.isdigit, value))


def test_ambiguous_characters_can_be_left_out():
    text = "".join(generator.generate_password(128, avoid_ambiguous=True)[0] for _ in range(20))
    assert not set(text) & generator.AMBIGUOUS


def test_entropy_is_exact():
    assert generator.generate_password(8, True, False, False, False)[1] == round(
        8 * math.log2(26), 1
    )
    # Two kinds: every string, minus those made of only one kind.
    expected = math.log2(36**8 - 26**8 - 10**8)
    assert generator.generate_password(8, True, False, True, False)[1] == round(expected, 1)


def test_wordlist_is_the_full_eff_list():
    words = generator.wordlist()
    assert len(words) == len(set(words)) == 7776


def test_passphrase():
    value, bits = generator.generate_passphrase(6, " ", True)
    assert len(value.split(" ")) == 6 and value[0].isupper() and bits == 77.5


@pytest.mark.parametrize(
    "call",
    [
        lambda: generator.generate_password(4),
        lambda: generator.generate_password(20, False, False, False, False),
        lambda: generator.generate_passphrase(2),
    ],
)
def test_unsafe_settings_are_refused(call):
    with pytest.raises(ValueError):
        call()
