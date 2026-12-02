from __future__ import annotations

import time
from pathlib import Path

import dns.name
import dns.resolver
import dns.rrset
import httpx
import pytest

from agent.chat import ChatSession
from agent.config import LookupConfig, load_config
from agent.tools import lookup_tools, registry
from agent.tools.lookup_tools import (
    RdapTarget,
    _match_service,
    dns_lookup,
    parse_whois_target,
    reverse_dns,
    validate_hostname,
    whois_lookup,
)

CFG = LookupConfig(nameservers=("192.0.2.53",), timeout_seconds=2.0)
LOOKUPS = ("dns_lookup", "reverse_dns", "whois_lookup")


# -- validation --------------------------------------------------------------------


def test_validate_hostname_normalises() -> None:
    assert validate_hostname("Example.COM.") == "example.com"
    assert validate_hostname("_dmarc.example.org") == "_dmarc.example.org"
    assert validate_hostname("bücher.example") == "xn--bcher-kva.example"


@pytest.mark.parametrize(
    "value",
    ["", ".", "a b.com", "-bad.com", "bad-.com", "x;rm -rf /.com", "a..com", "a" * 64 + ".com", None, 3],
)
def test_validate_hostname_rejects(value) -> None:
    with pytest.raises(ValueError):
        validate_hostname(value)


def test_parse_whois_target() -> None:
    assert parse_whois_target(" 8.8.8.8 ") == RdapTarget("ip", "8.8.8.8", "ipv4")
    assert parse_whois_target("2001:4860:4860::8888") == RdapTarget(
        "ip", "2001:4860:4860::8888", "ipv6"
    )
    assert parse_whois_target("AS3320") == RdapTarget("autnum", "3320", "asn")
    assert parse_whois_target("as13335") == RdapTarget("autnum", "13335", "asn")
    assert parse_whois_target("Evil.Example.COM") == RdapTarget("domain", "evil.example.com", "dns")


@pytest.mark.parametrize("value", ["10.0.0.1", "127.0.0.1", "192.168.1.1", "fe80::1", "203.0.113.7", "localhost", "AS0", ""])
def test_parse_whois_target_rejects(value) -> None:
    with pytest.raises(ValueError):
        parse_whois_target(value)


def test_bootstrap_matching_prefers_most_specific() -> None:
    ip_services = [
        [["8.0.0.0/8"], ["https://rdap.arin.net/registry/"]],
        [["8.8.0.0/16"], ["http://insecure.example/", "https://rdap.specific.example"]],
    ]
    assert _match_service(RdapTarget("ip", "8.8.8.8", "ipv4"), ip_services) == "https://rdap.specific.example/"
    assert _match_service(RdapTarget("ip", "8.1.1.1", "ipv4"), ip_services) == "https://rdap.arin.net/registry/"
    assert _match_service(RdapTarget("ip", "9.1.1.1", "ipv4"), ip_services) is None

    dns_services = [[["com", "net"], ["https://rdap.verisign.com/com/v1/"]], [["uk"], ["http://only-http/"]]]
    assert _match_service(RdapTarget("domain", "a.evil.com", "dns"), dns_services) == "https://rdap.verisign.com/com/v1/"
    assert _match_service(RdapTarget("domain", "evil.co.uk", "dns"), dns_services) is None

    asn_services = [[["1-1876", "3154-3353"], ["https://rdap.arin.net/registry/"]], [["3320"], ["https://rdap.db.ripe.net/"]]]
    assert _match_service(RdapTarget("autnum", "3320", "asn"), asn_services) == "https://rdap.db.ripe.net/"
    assert _match_service(RdapTarget("autnum", "100", "asn"), asn_services) == "https://rdap.arin.net/registry/"


# -- DNS -------------------------------------------------------------------------


class FakeAnswer:
    def __init__(self, qname: dns.name.Name, rrset: dns.rrset.RRset) -> None:
        self.canonical_name = rrset.name
        self.rrset = rrset

    def __iter__(self):
        return iter(self.rrset)

    def __len__(self) -> int:
        return len(self.rrset)


class FakeResolver:
    def __init__(self, records: dict[tuple[str, str], list[str]]) -> None:
        self.records = records
        self.queries: list[tuple[str, str]] = []

    def resolve(self, qname, rdtype, search=True):
        assert search is False, "search domains must never be appended"
        key = (qname.to_text(), rdtype)
        self.queries.append(key)
        if key not in self.records:
            raise dns.resolver.NXDOMAIN()
        rrset = dns.rrset.from_text_list(qname, 300, "IN", rdtype, self.records[key])
        return FakeAnswer(qname, rrset)


@pytest.fixture
def fake_dns(monkeypatch):
    fake = FakeResolver({})
    monkeypatch.setattr(lookup_tools, "_resolver", lambda cfg: fake)
    return fake


def test_dns_lookup(fake_dns) -> None:
    fake_dns.records[("evil.example.com.", "MX")] = ["10 mx.evil.example.com."]
    output = dns_lookup("Evil.Example.com", "mx", CFG)
    assert output.splitlines()[0] == "MX evil.example.com. via configured resolver 192.0.2.53"
    assert "10 mx.evil.example.com." in output
    assert "NXDOMAIN" in dns_lookup("gone.example.com", "A", CFG)


def test_dns_lookup_ptr_accepts_ip_but_other_types_refuse_it(fake_dns) -> None:
    fake_dns.records[("7.113.0.203.in-addr.arpa.", "PTR")] = ["host.example.net."]
    assert "host.example.net." in dns_lookup("203.0.113.7", "PTR", CFG)
    with pytest.raises(ValueError):
        dns_lookup("203.0.113.7", "A", CFG)
    with pytest.raises(ValueError):
        dns_lookup("example.com", "ANY", CFG)


def test_reverse_dns_forward_confirmation(fake_dns) -> None:
    fake_dns.records[("7.113.0.203.in-addr.arpa.", "PTR")] = ["good.example.net.", "liar.example.org."]
    fake_dns.records[("good.example.net.", "A")] = ["203.0.113.7"]
    fake_dns.records[("liar.example.org.", "A")] = ["198.51.100.1"]
    output = reverse_dns("203.0.113.7", CFG)
    assert "203.0.113.7 -> good.example.net.  [forward-confirmed]" in output
    assert "203.0.113.7 -> liar.example.org.  [NOT forward-confirmed: A records are 198.51.100.1]" in output


def test_reverse_dns_without_ptr(fake_dns) -> None:
    assert "no PTR name: NXDOMAIN" in reverse_dns("2001:db8::1", CFG)


# -- RDAP ------------------------------------------------------------------------

DOMAIN_RDAP = {
    "objectClassName": "domain",
    "handle": "123_DOMAIN_COM-VRSN",
    "ldhName": "EVIL.COM",
    "status": ["client transfer prohibited"],
    "events": [
        {"eventAction": "registration", "eventDate": "2026-11-30T10:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2027-11-30T10:00:00Z"},
    ],
    "nameservers": [{"ldhName": "NS1.EVIL.COM"}, {"ldhName": "NS2.EVIL.COM"}],
    "secureDNS": {"delegationSigned": False},
    "entities": [
        {
            "roles": ["registrar"],
            "publicIds": [{"type": "IANA Registrar ID", "identifier": "1234"}],
            "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Cheap Names Inc."]]],
            "entities": [
                {
                    "roles": ["abuse"],
                    "vcardArray": [
                        "vcard",
                        [["fn", {}, "text", "Abuse Desk"], ["email", {}, "text", "abuse@cheapnames.example"]],
                    ],
                }
            ],
        }
    ],
    "port43": "whois.cheapnames.example",
}


@pytest.fixture
def fake_rdap(monkeypatch):
    requests: list[str] = []
    responses: dict[str, tuple[int, object]] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        status, body, *headers = responses.get(str(request.url), (404, {"errorCode": 404}))
        return httpx.Response(status, json=body, headers=headers[0] if headers else None)

    real_client = httpx.Client
    monkeypatch.setattr(
        lookup_tools.httpx,
        "Client",
        lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs),
    )
    now = time.monotonic()
    monkeypatch.setattr(
        lookup_tools,
        "_bootstrap_cache",
        {registry: (now, services) for registry, services in BOOTSTRAP_SERVICES.items()},
    )
    return requests, responses


BOOTSTRAP_SERVICES = {
    "dns": [[["com"], ["https://rdap.registry.example/"]]],
    "ipv4": [
        [["8.0.0.0/8"], ["https://rdap.rir.example/"]],
        [["9.0.0.0/8"], ["https://rdap.other-rir.example/rdap/"]],
    ],
    "ipv6": [],
    "asn": [],
}


def test_whois_domain_falls_back_to_registered_parent(fake_rdap) -> None:
    requests, responses = fake_rdap
    responses["https://rdap.registry.example/domain/evil.com"] = (200, DOMAIN_RDAP)
    output = whois_lookup("cdn.evil.com", CFG)
    assert requests == [
        "https://rdap.registry.example/domain/cdn.evil.com",
        "https://rdap.registry.example/domain/evil.com",
    ]
    assert "cdn.evil.com itself is not registered; showing parent domain evil.com" in output
    assert "registration: 2026-11-30T10:00:00Z" in output
    assert "nameservers: NS1.EVIL.COM, NS2.EVIL.COM" in output
    assert "registrar: Cheap Names Inc. IANA Registrar ID 1234" in output
    assert "abuse: Abuse Desk <abuse@cheapnames.example>" in output


def test_whois_ip_network(fake_rdap) -> None:
    _, responses = fake_rdap
    responses["https://rdap.rir.example/ip/8.8.8.8"] = (
        200,
        {
            "objectClassName": "ip network",
            "handle": "NET-8-8-8-0-2",
            "name": "GOGL",
            "startAddress": "8.8.8.0",
            "endAddress": "8.8.8.255",
            "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}],
            "country": "US",
            "entities": [{"roles": ["registrant"], "handle": "GOGL", "vcardArray": ["vcard", [["fn", {}, "text", "Google LLC"]]]}],
        },
    )
    output = whois_lookup("8.8.8.8", CFG)
    assert "range: 8.8.8.0 - 8.8.8.255" in output
    assert "cidr: 8.8.8.0/24" in output
    assert "registrant: Google LLC handle GOGL" in output


def test_whois_errors(fake_rdap) -> None:
    assert "not registered" in whois_lookup("nothing-here.com", CFG)
    _, responses = fake_rdap
    responses["https://rdap.rir.example/ip/8.8.4.4"] = (429, {})
    assert "rate-limiting" in whois_lookup("8.8.4.4", CFG)
    with pytest.raises(ValueError, match="no RDAP service"):
        whois_lookup("evil.org", CFG)


def test_whois_follows_redirect_to_listed_registry(fake_rdap) -> None:
    requests, responses = fake_rdap
    responses["https://rdap.rir.example/ip/8.8.8.8"] = (
        301, {}, {"Location": "https://rdap.other-rir.example/rdap/ip/8.8.8.8"}
    )
    responses["https://rdap.other-rir.example/rdap/ip/8.8.8.8"] = (
        200, {"objectClassName": "ip network", "handle": "MOVED"}
    )
    output = whois_lookup("8.8.8.8", CFG)
    assert "handle: MOVED" in output
    assert requests[-1] == "https://rdap.other-rir.example/rdap/ip/8.8.8.8"


@pytest.mark.parametrize(
    "location",
    [
        "http://rdap.other-rir.example/rdap/ip/8.8.8.8",
        "https://10.0.0.5/ip/8.8.8.8",
        "https://internal.corp.example/ip/8.8.8.8",
        "https://rdap.other-rir.example:8443/ip/8.8.8.8",
    ],
)
def test_whois_refuses_redirect_before_contacting_it(fake_rdap, location) -> None:
    requests, responses = fake_rdap
    responses["https://rdap.rir.example/ip/8.8.8.8"] = (302, {}, {"Location": location})
    output = whois_lookup("8.8.8.8", CFG)
    assert output.startswith("ERROR:") and "not followed" in output
    assert requests == ["https://rdap.rir.example/ip/8.8.8.8"]


def test_whois_refuses_redirect_loops(fake_rdap) -> None:
    requests, responses = fake_rdap
    responses["https://rdap.rir.example/ip/8.8.8.8"] = (
        302, {}, {"Location": "https://rdap.rir.example/ip/8.8.8.8"}
    )
    assert "more than" in whois_lookup("8.8.8.8", CFG)
    assert len(requests) == lookup_tools.MAX_HTTP_REDIRECTS + 1


def test_whois_uses_the_approved_server_even_after_cache_expiry(fake_rdap, monkeypatch) -> None:
    requests, responses = fake_rdap
    arguments, _ = registry.prepare_approval("whois_lookup", {"target": "8.8.8.8"}, "web-01", CFG)
    stale = {k: (v[0] - 2 * lookup_tools._BOOTSTRAP_TTL, v[1]) for k, v in lookup_tools._bootstrap_cache.items()}
    monkeypatch.setattr(lookup_tools, "_bootstrap_cache", stale)
    responses["https://rdap.rir.example/ip/8.8.8.8"] = (200, {"objectClassName": "ip network"})
    whois_lookup(arguments["target"], CFG, server=arguments["server"])
    assert requests == ["https://rdap.rir.example/ip/8.8.8.8"]
    with pytest.raises(ValueError, match="not an RDAP server listed by IANA"):
        whois_lookup("8.8.8.8", CFG, server="https://attacker.example/")


def test_cold_cache_approval_makes_no_request(fake_rdap, monkeypatch) -> None:
    requests, responses = fake_rdap
    monkeypatch.setattr(lookup_tools, "_bootstrap_cache", {})
    arguments, shown = registry.prepare_approval("whois_lookup", {"target": "8.8.8.8"}, "web-01", CFG)
    assert requests == []
    assert arguments == {"target": "8.8.8.8"}
    assert shown["contacts"].startswith("data.iana.org over HTTPS")

    responses[lookup_tools.IANA_BOOTSTRAP["ipv4"]] = (200, {"services": BOOTSTRAP_SERVICES["ipv4"]})
    responses["https://rdap.rir.example/ip/8.8.8.8"] = (200, {"objectClassName": "ip network"})
    whois_lookup(arguments["target"], CFG)
    assert requests == [lookup_tools.IANA_BOOTSTRAP["ipv4"], "https://rdap.rir.example/ip/8.8.8.8"]


def test_bootstrap_download_refuses_foreign_redirect(fake_rdap, monkeypatch) -> None:
    requests, responses = fake_rdap
    monkeypatch.setattr(lookup_tools, "_bootstrap_cache", {})
    responses[lookup_tools.IANA_BOOTSTRAP["ipv4"]] = (
        302, {}, {"Location": "http://data.iana.org/rdap/ipv4.json"}
    )
    with pytest.raises(ValueError, match="bootstrap download refused"):
        whois_lookup("8.8.8.8", CFG)
    assert requests == [lookup_tools.IANA_BOOTSTRAP["ipv4"]]


def test_rdap_formatting_survives_hostile_structure() -> None:
    hostile = {
        "objectClassName": "domain",
        "ldhName": "x" * 5000,
        "entities": [None, {"roles": "not-a-list", "vcardArray": ["vcard", "garbage"]}, {"vcardArray": [1, [[1, 2]]]}],
        "events": [{"eventAction": None}, "junk"],
        "status": "not-a-list",
        "nameservers": [None, {"ldhName": 5}],
    }
    output = lookup_tools.format_rdap(hostile, "https://rdap.example/domain/x")
    assert max(len(line) for line in output.splitlines()) < 400


# -- approval and routing --------------------------------------------------------


def test_lookups_are_gated_chat_only(salt_cfg) -> None:
    unattended = {tool["function"]["name"] for tool in registry.investigation_tools(salt_cfg)}
    chat = {tool["function"]["name"] for tool in registry.CHAT_TOOLS}
    for name in LOOKUPS + ("stat_file_minion",):
        assert name in chat
        assert name not in unattended
        assert registry.approval_required(name, salt_cfg)
        assert registry.call_investigation_tool(name, {}, "web-01", salt_cfg) is None
        assert registry.call_chat_tool(name, {}, "web-01", salt_cfg).startswith("REFUSED")
    for name in ("get_network_connections", "get_process_details", "verify_packages"):
        assert name in unattended
        assert not registry.approval_required(name, salt_cfg)


def test_prepare_approval_for_lookups(fake_rdap) -> None:
    arguments, shown = registry.prepare_approval(
        "dns_lookup", {"name": "Evil.COM.", "record_type": "txt"}, "web-01", CFG
    )
    assert arguments == {"name": "evil.com", "record_type": "TXT"}
    assert shown["runs_on"] == "salt master"
    assert shown["query"] == "TXT evil.com"
    assert "192.0.2.53" in shown["contacts"]

    arguments, shown = registry.prepare_approval("reverse_dns", {"ip": " 8.8.8.8"}, "web-01", CFG)
    assert arguments == {"ip": "8.8.8.8"}
    assert shown["query"].startswith("PTR 8.8.8.8")

    arguments, shown = registry.prepare_approval(
        "whois_lookup", {"target": "a.b.evil.com", "server": "https://attacker.example/"}, "web-01", CFG
    )
    assert arguments == {"target": "a.b.evil.com", "server": "https://rdap.registry.example/"}
    assert shown["contacts"].startswith("rdap.registry.example ")
    assert "parent domains" in shown["query"]
    requests, _ = fake_rdap
    assert requests == []

    for name, bad in [
        ("dns_lookup", {"name": "evil.com; id"}),
        ("dns_lookup", {"name": "8.8.8.8", "record_type": "A"}),
        ("reverse_dns", {"ip": "not-an-ip"}),
        ("whois_lookup", {"target": "10.1.2.3"}),
    ]:
        with pytest.raises(ValueError):
            registry.prepare_approval(name, bad, "web-01", CFG)


def test_approved_lookup_is_dispatched(fake_dns, salt_cfg) -> None:
    fake_dns.records[("evil.com.", "A")] = ["198.51.100.9"]
    output = registry.call_chat_tool(
        "dns_lookup", {"name": "evil.com"}, "web-01", salt_cfg, operator_approved=True, lookup_cfg=CFG
    )
    assert "198.51.100.9" in output


def test_system_prompt_mentions_lookups(llm_cfg, salt_cfg) -> None:
    session = ChatSession("web-01", llm_cfg, salt_cfg, lookup_cfg=CFG)
    try:
        prompt = session.messages[0]["content"]
        assert "`whois_lookup`" in prompt and "run on the Salt master" in prompt
        assert "`stat_file_minion`" in prompt
    finally:
        session.close()


# -- config ----------------------------------------------------------------------

BASE_CONFIG = """
[scanning]
parallel_hosts = 1
scan_period = "daily"
[llm]
url = "http://llm.invalid/v1"
access_token = "x"
model = "m"
threat_model_path = "t"
task_path = "t"
[salt]
repo_path = "/srv/salt"
[celery]
broker_url = "redis://"
result_backend = "redis://"
"""


def test_lookup_config(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text(BASE_CONFIG, encoding="utf-8")
    assert load_config(path).lookups == LookupConfig()

    path.write_text(BASE_CONFIG + '[lookups]\nnameservers = ["10.0.0.53", "::1"]\ntimeout_seconds = 3\n')
    assert load_config(path).lookups == LookupConfig(nameservers=("10.0.0.53", "::1"), timeout_seconds=3.0)

    path.write_text(BASE_CONFIG + '[lookups]\nnameservers = ["dns.example"]\n')
    with pytest.raises(ValueError, match="IP addresses"):
        load_config(path)
