import pytest
from nyx.core.network import is_valid_ip, resolve, expand_cidr


class TestIsValidIp:
    def test_valid_ip(self):
        assert is_valid_ip("192.168.1.1") is True

    def test_valid_ip_zeros(self):
        assert is_valid_ip("0.0.0.0") is True

    def test_valid_ip_broadcast(self):
        assert is_valid_ip("255.255.255.255") is True

    def test_invalid_ip_out_of_range(self):
        assert is_valid_ip("999.0.0.1") is False

    def test_invalid_ip_hostname(self):
        assert is_valid_ip("example.com") is False

    def test_invalid_ip_empty(self):
        assert is_valid_ip("") is False

    def test_invalid_ip_partial(self):
        assert is_valid_ip("192.168") is False


class TestResolve:
    def test_resolve_ip_passthrough(self):
        assert resolve("93.184.216.34") == "93.184.216.34"

    def test_resolve_hostname(self):
        ip = resolve("example.com")
        assert is_valid_ip(ip)

    def test_resolve_invalid_host(self):
        with pytest.raises(ValueError, match="could not resolve"):
            resolve("this.host.does.not.exist.invalid")


class TestExpandCidr:
    def test_expand_cidr_small(self):
        ips = expand_cidr("192.168.1.0/30")
        assert ips == ["192.168.1.1", "192.168.1.2"]

    def test_expand_cidr_24(self):
        ips = expand_cidr("10.0.0.0/24")
        assert len(ips) == 254
        assert ips[0] == "10.0.0.1"
        assert ips[-1] == "10.0.0.254"

    def test_expand_cidr_strict_false(self):
        # host bits set — should not raise
        ips = expand_cidr("192.168.1.5/24")
        assert "192.168.1.5" in ips

    def test_expand_cidr_invalid(self):
        with pytest.raises(ValueError, match="invalid CIDR"):
            expand_cidr("not-a-cidr")
