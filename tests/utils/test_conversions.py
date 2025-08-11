from surf.utils.conversions import (
    convert_csv_boolean,
)


class TestConversions:

    def test_csv_boolean_conversions(self) -> None:
        assert convert_csv_boolean(True) == "TRUE"
        assert convert_csv_boolean(False) == "FALSE"
        assert convert_csv_boolean("true") == "TRUE"
        assert convert_csv_boolean("false") == "FALSE"
        assert convert_csv_boolean("TRUE") == "TRUE"
        assert convert_csv_boolean("FALSE") == "FALSE"
        assert convert_csv_boolean("True") == "TRUE"
        assert convert_csv_boolean("False") == "FALSE"
        assert convert_csv_boolean("trUe") == "TRUE"
        assert convert_csv_boolean("fAlsE") == "FALSE"
        assert convert_csv_boolean(None) is None
        assert convert_csv_boolean("invalid") is None
        assert convert_csv_boolean(42) is None  # type: ignore
