from surf.utils.qol import clamp


class TestQol:
    def test_clamp(self) -> None:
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
