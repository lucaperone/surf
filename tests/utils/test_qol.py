from surf.utils.qol import clamp, safe_float_parse


def test_clamp() -> None:
    """Tests the clamp function."""
    assert clamp(5, 0, 10) == 5
    assert clamp(-5, 0, 10) == 0
    assert clamp(15, 0, 10) == 10
    assert clamp(0, 0, 10) == 0
    assert clamp(10, 0, 10) == 10
    assert clamp(5.5, 0.0, 10.5) == 5.5
    assert clamp(-5.5, 0.5, 10.5) == 0.5
    assert clamp(15.5, 0.5, 10.5) == 10.5
    assert clamp(0.0, 0.5, 10.5) == 0.5
    assert clamp(10.5, 0.5, 10.5) == 10.5


def test_safe_float_parse() -> None:
    """Tests the safe_float_parse function."""
    assert safe_float_parse("5.5") == 5.5
    assert safe_float_parse("-5.5") == -5.5
    assert safe_float_parse("abc") is None
    assert safe_float_parse("") is None
    assert safe_float_parse(None) is None
