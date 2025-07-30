from surf.utils.regex import get_effective_prefixes, is_covered


class TestRegex:
    def test_get_effective_prefixes(self) -> None:
        """Tests the get_effective_prefixes function."""
        assert get_effective_prefixes("test.*?") == {"test"}
        assert get_effective_prefixes("test.sub.*?") == {"test.sub"}
        assert get_effective_prefixes("(test|example)\\..*?") == {"test", "example"}
        assert get_effective_prefixes("(test|example.sub)\\..*?") == {"test", "example.sub"}
        assert get_effective_prefixes("()\\..*?") == {""}

    def test_is_covered(self) -> None:
        """Tests the is_covered function."""
        assert is_covered({"test"}, {"test"})
        assert is_covered({"test"}, {"test", "example"})
        assert not is_covered({"test"}, {"example"})
        assert not is_covered({"test", "example"}, {"example"})
        assert not is_covered({"test"}, set())
        assert is_covered(set(), set())
        assert is_covered(set(), {"test"})
