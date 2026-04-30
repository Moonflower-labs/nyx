import json
from nyx.core.output import Result, print_result, print_results_json


class TestResult:
    def test_result_defaults(self):
        r = Result(host="127.0.0.1", port=80, state="open")
        assert r.service is None
        assert r.banner is None

    def test_result_with_service(self):
        r = Result(host="127.0.0.1", port=80, state="open", service="http")
        assert r.service == "http"

    def test_result_with_banner(self):
        r = Result(host="127.0.0.1", port=22, state="open",
                   service="ssh", banner="OpenSSH_9.0")
        assert r.banner == "OpenSSH_9.0"


class TestPrintResult:
    def test_print_open(self, capsys):
        r = Result(host="127.0.0.1", port=80, state="open", service="http")
        print_result(r)
        out = capsys.readouterr().out
        assert "80" in out
        assert "open" in out
        assert "http" in out

    def test_print_with_banner(self, capsys):
        r = Result(host="127.0.0.1", port=22, state="open",
                   service="ssh", banner="OpenSSH_9.0")
        print_result(r)
        out = capsys.readouterr().out
        assert "OpenSSH_9.0" in out


class TestPrintResultsJson:
    def test_json_output(self, capsys):
        results = [
            Result(host="127.0.0.1", port=80,  state="open",   service="http"),
            Result(host="127.0.0.1", port=443,
                   state="open",   service="https"),
        ]
        print_results_json(results)
        out = capsys.readouterr().out
        data = json.loads(out)
        assert len(data) == 2
        assert data[0]["port"] == 80
        assert data[1]["port"] == 443

    def test_json_null_fields(self, capsys):
        r = Result(host="127.0.0.1", port=80, state="open")
        print_results_json([r])
        out = capsys.readouterr().out
        data = json.loads(out)
        assert data[0]["service"] is None
        assert data[0]["banner"] is None
