import pytest
from nyx.core.utils import parse_ports


class TestParsePorts:
    def test_single_port(self):
        assert parse_ports("80") == [80]

    def test_multiple_ports(self):
        assert parse_ports("80,443,8080") == [80, 443, 8080]

    def test_range(self):
        assert parse_ports("1-5") == [1, 2, 3, 4, 5]

    def test_range_inclusive(self):
        result = parse_ports("1024-1024")
        assert result == [1024]

    def test_mixed(self):
        assert parse_ports("22,1-3,443") == [1, 2, 3, 22, 443]

    def test_deduplication(self):
        assert parse_ports("80,80,80") == [80]

    def test_sorted(self):
        assert parse_ports("443,80,22") == [22, 80, 443]

    def test_named_common(self):
        result = parse_ports("common")
        assert 80 in result
        assert 443 in result
        assert 22 in result

    def test_named_full(self):
        result = parse_ports("full")
        assert len(result) == 65535
        assert result[0] == 1
        assert result[-1] == 65535

    def test_invalid_port_zero(self):
        with pytest.raises(ValueError, match="invalid ports"):
            parse_ports("0")

    def test_invalid_port_too_high(self):
        with pytest.raises(ValueError, match="invalid ports"):
            parse_ports("65536")
