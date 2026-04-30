import errno
import socket
from unittest.mock import patch, MagicMock

from nyx.core.scanner import scan_port, scan_host, grab_banner, SERVICES
from nyx.core.output import Result


class TestScanPort:
    def test_open_port(self):
        with patch("nyx.core.scanner.socket.socket") as mock_sock_cls:
            mock_sock = MagicMock()
            mock_sock.connect_ex.return_value = 0
            mock_sock_cls.return_value.__enter__.return_value = mock_sock

            result = scan_port("127.0.0.1", 80)
            assert result.state == "open"
            assert result.port == 80
            assert result.service == "http"

    def test_closed_port(self):
        with patch("nyx.core.scanner.socket.socket") as mock_sock_cls:
            mock_sock = MagicMock()
            mock_sock.connect_ex.return_value = errno.ECONNREFUSED
            mock_sock_cls.return_value.__enter__.return_value = mock_sock

            result = scan_port("127.0.0.1", 9999)
            assert result.state == "closed"

    def test_filtered_port(self):
        with patch("nyx.core.scanner.socket.socket") as mock_sock_cls:
            mock_sock = MagicMock()
            mock_sock.connect_ex.return_value = 35  # ETIMEDOUT on macOS
            mock_sock_cls.return_value.__enter__.return_value = mock_sock

            result = scan_port("127.0.0.1", 9998)
            assert result.state == "filtered"

    def test_unknown_service(self):
        with patch("nyx.core.scanner.socket.socket") as mock_sock_cls:
            mock_sock = MagicMock()
            mock_sock.connect_ex.return_value = 0
            mock_sock_cls.return_value.__enter__.return_value = mock_sock

            result = scan_port("127.0.0.1", 12345)
            assert result.service == "unknown"


class TestScanHost:
    def test_returns_only_open(self):
        results = [
            Result(host="127.0.0.1", port=80,  state="open",   service="http"),
            Result(host="127.0.0.1", port=81,
                   state="closed", service="unknown"),
            Result(host="127.0.0.1", port=443,
                   state="open",   service="https"),
        ]
        with patch("nyx.core.scanner.scan_port", side_effect=results):
            open_results = scan_host("127.0.0.1", [80, 81, 443])
            assert len(open_results) == 2
            assert all(r.state == "open" for r in open_results)

    def test_empty_when_all_closed(self):
        closed = Result(host="127.0.0.1", port=80,
                        state="closed", service="http")
        with patch("nyx.core.scanner.scan_port", return_value=closed):
            results = scan_host("127.0.0.1", [80])
            assert results == []


class TestGrabBanner:
    def test_raw_banner(self):
        mock_sock = MagicMock()
        mock_sock.recv.return_value = b"SSH-2.0-OpenSSH_9.0\r\n"
        mock_sock.__enter__ = lambda s: s
        mock_sock.__exit__ = MagicMock(return_value=False)

        with patch("nyx.core.scanner.socket.socket", return_value=mock_sock):
            banner = grab_banner("127.0.0.1", 22)
            assert banner == "SSH-2.0-OpenSSH_9.0"

    def test_http_banner(self):
        response = b"HTTP/1.1 200 OK\r\nServer: nginx/1.24\r\nContent-Type: text/html\r\n\r\n"
        mock_sock = MagicMock()
        mock_sock.recv.side_effect = [response, b""]
        mock_sock.__enter__ = lambda s: s
        mock_sock.__exit__ = MagicMock(return_value=False)

        with patch("nyx.core.scanner.socket.create_connection", return_value=mock_sock):
            banner = grab_banner("127.0.0.1", 80)
            assert banner == "nginx/1.24"

    def test_banner_timeout_returns_none(self):
        mock_sock = MagicMock()
        mock_sock.recv.side_effect = socket.timeout
        mock_sock.__enter__ = lambda s: s
        mock_sock.__exit__ = MagicMock(return_value=False)

        with patch("nyx.core.scanner.socket.socket", return_value=mock_sock):
            banner = grab_banner("127.0.0.1", 22)
            assert banner is None

    def test_banner_exception_returns_none(self):
        with patch("nyx.core.scanner.socket.socket", side_effect=OSError):
            banner = grab_banner("127.0.0.1", 22)
            assert banner is None


class TestServices:
    def test_known_services(self):
        assert SERVICES[22] == "ssh"
        assert SERVICES[80] == "http"
        assert SERVICES[443] == "https"
        assert SERVICES[3306] == "mysql"

    def test_get_unknown(self):
        assert SERVICES.get(12345, "unknown") == "unknown"
