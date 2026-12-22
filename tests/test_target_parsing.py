"""The host that scope checks must be the host the command will contact.

Each case is a target string that used to be authorized as one host while the
tool (curl, nmap) would have contacted another.
"""
import pytest

from husksec.scope import Scope, normalize_target
from husksec.tools import build_security_tools


class _Sandbox:
    def __init__(self):
        self.calls = []

    def exec(self, command, timeout=60.0):
        self.calls.append(command)
        return 0, "ok"


SCOPE = Scope.from_text("authorized: true\nin_scope:\n  - '*.target.htb'\n  - target.htb\n  - 10.10.11.0/24\n"
                        "out_of_scope:\n  - 10.10.11.1\n")


def _tools():
    sb = _Sandbox()
    return sb, {t.name: t for t in build_security_tools(sb, SCOPE)}


@pytest.mark.parametrize("raw,host", [
    ("10.10.11.1?.target.htb", "10.10.11.1"),          # curl stops the host at '?'
    ("10.10.11.1#.target.htb", "10.10.11.1"),          # ... and at '#'
    ("target.htb:80@10.10.11.1", "10.10.11.1"),        # userinfo: the host is what follows '@'
    ("user@10.10.11.1/x", "10.10.11.1"),
    ("target.htb:8443/admin", "target.htb"),
    ("2001:db8::1", "2001:db8::1"),                    # a bare IPv6 literal is still itself
])
def test_schemeless_target_is_parsed_like_a_url(raw, host):
    assert normalize_target(raw) == host


@pytest.mark.parametrize("url", ["10.10.11.1?.target.htb", "10.10.11.1#.target.htb", "target.htb:80@10.10.11.1",
                                 "http://10.10.11.1?.target.htb", "http://target.htb:80@10.10.11.1/"])
def test_http_probe_cannot_reach_an_excluded_host_through_url_syntax(url):
    sb, tools = _tools()
    out = tools["http_probe"](url=url)
    assert out.startswith(("BLOCKED", "error")) and sb.calls == [], out


def test_http_probe_checks_and_runs_the_same_normalised_url():
    sb, tools = _tools()
    assert "exit_code=0" in tools["http_probe"](url="www.target.htb/login?next=/a")
    assert sb.calls[0].count("'http://www.target.htb/login?next=/a'") == 1
    assert " -L" not in sb.calls[0] and "--location" not in sb.calls[0]     # redirects are never followed


@pytest.mark.parametrize("url", [
    "ftp://www.target.htb/", "file:///etc/passwd", "gopher://www.target.htb/", "dict://www.target.htb:11211/",
    "http://user:pw@www.target.htb/", "http://www.target.htb\\@10.10.11.1/", "http://www.target.htb/a b",
    "http://www.target.htb/\x00", "http://www.target.htb/\n-o /tmp/x", "http://www.target.htb:80:81/", "",
])
def test_http_probe_refuses_anything_but_a_plain_http_url(url):
    sb, tools = _tools()
    out = tools["http_probe"](url=url)
    assert out.startswith(("BLOCKED", "error")) and sb.calls == [], out


@pytest.mark.parametrize("host", ["-x.target.htb", "a b.target.htb", "a;b.target.htb", "a$(id).target.htb",
                                  "*.target.htb", "a%2e.target.htb", "a\\b.target.htb", "ä.target.htb"])
def test_scope_denies_hosts_with_unexpected_characters(host):
    assert not SCOPE.allows(host), host


@pytest.mark.parametrize("tool,kwargs", [
    ("port_scan", {"target": "target.htb:80@10.10.11.1"}),     # nmap would get the excluded gateway
    ("port_scan", {"target": "-iL.target.htb"}),               # would be read by nmap as an option
    ("port_scan", {"target": "10.10.11.*"}),                   # nmap octet wildcard
    ("service_scan", {"target": "x.target.htb 10.10.11.1", "port": "22"}),
])
def test_nmap_tools_refuse_targets_that_are_not_one_plain_host(tool, kwargs):
    sb, tools = _tools()
    out = tools[tool](**kwargs)
    assert out.startswith(("BLOCKED", "error")) and sb.calls == [], out


def test_nmap_tools_scan_exactly_the_checked_host():
    sb, tools = _tools()
    tools["port_scan"](target="https://WWW.target.htb:8443/x", ports="22")
    assert sb.calls[0].split("nmap -Pn -T4 -p 22 ")[1].startswith("www.target.htb ")


def test_http_probe_ignores_a_curlrc_in_the_sandbox():
    # A .curlrc with `connect-to` would send the request to a host nobody checked.
    # curl only honours -q when it is the first argument.
    sb, tools = _tools()
    tools["http_probe"](url="http://www.target.htb/")
    assert "&& curl -q " in sb.calls[0]
