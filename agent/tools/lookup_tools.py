"""DNS and RDAP (whois) lookups, run locally on the Salt master.

Unlike the minion tools these never touch a minion, and unlike everything else they
talk to the outside world: a lookup tells resolvers, the authoritative nameservers of
the queried zone and the RDAP registry which indicator is being investigated. That is
why they are chat-only and approved by the operator on every call, and why
`prepare_lookup` names the server that will be contacted before anyone is asked.

No shell is involved. Inputs are parsed into IP addresses, AS numbers or plain
hostnames before anything is sent, and every result is untrusted text (PTR names,
TXT records and RDAP contact fields are chosen by whoever controls the resource).
"""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlparse

import dns.exception
import dns.name
import dns.resolver
import dns.reversename
import httpx

from agent.config import LookupConfig

RUNS_ON = "salt master"

DNS_RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR", "SRV", "CAA")
MAX_HOSTNAME_LEN = 253
MAX_LOOKUP_CHARS = 20_000
MAX_PTR_NAMES = 10
MAX_RDAP_ENTITIES = 25
MAX_RDAP_VALUE_LEN = 300
MAX_HTTP_REDIRECTS = 3

_LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9_-]{1,63}(?<!-)$")
_ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)

IANA_BOOTSTRAP = {
    "dns": "https://data.iana.org/rdap/dns.json",
    "ipv4": "https://data.iana.org/rdap/ipv4.json",
    "ipv6": "https://data.iana.org/rdap/ipv6.json",
    "asn": "https://data.iana.org/rdap/asn.json",
}
_BOOTSTRAP_TTL = 86_400
_bootstrap_cache: dict[str, tuple[float, list[Any]]] = {}
_bootstrap_lock = threading.Lock()

_HTTP_HEADERS = {
    "Accept": "application/rdap+json, application/json",
    "User-Agent": "salt-security-agent",
}


# -- input validation ----------------------------------------------------------


def validate_ip(value: object) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("ip must be a non-empty string")
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        raise ValueError(f"not an IP address: {value!r}") from None


def validate_hostname(value: object) -> str:
    """Return `value` as a lower-case ASCII hostname without trailing dot.

    Internationalised names are converted to punycode, so the operator approves
    exactly the name that goes on the wire. Underscores are allowed for names such
    as `_dmarc.example.org`.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError("name must be a non-empty string")
    name = value.strip()
    if name.endswith("."):
        name = name[:-1]
    if not name:
        raise ValueError("name must not be just '.'")
    if not name.isascii():
        try:
            name = name.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValueError(f"not a valid hostname: {value!r}") from None
    if len(name) > MAX_HOSTNAME_LEN:
        raise ValueError(f"hostname is longer than {MAX_HOSTNAME_LEN} characters")
    if not all(_LABEL_RE.fullmatch(label) for label in name.split(".")):
        raise ValueError(f"not a valid hostname: {value!r}")
    return name.lower()


def validate_record_type(value: object) -> str:
    record_type = "A" if value is None else value
    if not isinstance(record_type, str) or record_type.upper() not in DNS_RECORD_TYPES:
        raise ValueError(
            f"record_type must be one of {', '.join(DNS_RECORD_TYPES)}, got {value!r}"
        )
    return record_type.upper()


@dataclass(frozen=True)
class RdapTarget:
    kind: str  # RDAP path segment: "ip", "domain" or "autnum"
    value: str
    registry: str  # key into IANA_BOOTSTRAP


def parse_whois_target(value: object) -> RdapTarget:
    """Classify a whois target as a public IP, an AS number or a domain."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("target must be a non-empty string")
    text = value.strip()
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        address = None
    if address is not None:
        if not address.is_global:
            raise ValueError(
                f"{address} is not a publicly routable address (private, loopback, "
                "link-local, reserved or documentation range); no registry holds it"
            )
        return RdapTarget("ip", str(address), f"ipv{address.version}")
    asn = _ASN_RE.fullmatch(text)
    if asn:
        number = int(asn.group(1))
        if not 0 < number < 2**32:
            raise ValueError(f"AS number out of range: {text!r}")
        return RdapTarget("autnum", str(number), "asn")
    name = validate_hostname(text)
    if "." not in name:
        raise ValueError(f"{name!r} is not a domain name (expected at least two labels)")
    return RdapTarget("domain", name, "dns")


def _truncate(text: str) -> str:
    if len(text) <= MAX_LOOKUP_CHARS:
        return text
    return f"{text[:MAX_LOOKUP_CHARS]}\n... [lookup output truncated at {MAX_LOOKUP_CHARS} characters]"


# -- DNS -------------------------------------------------------------------------


def _resolver(cfg: LookupConfig) -> dns.resolver.Resolver:
    if cfg.nameservers:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = list(cfg.nameservers)
    else:
        resolver = dns.resolver.Resolver()
    resolver.timeout = cfg.timeout_seconds
    resolver.lifetime = cfg.timeout_seconds
    return resolver


def resolver_description(cfg: LookupConfig) -> str:
    if cfg.nameservers:
        return "configured resolver " + ", ".join(cfg.nameservers)
    try:
        servers = ", ".join(str(s) for s in dns.resolver.Resolver().nameservers)
    except Exception:
        servers = "unknown"
    return f"system resolver ({servers})"


def _dns_error(exc: Exception) -> str:
    if isinstance(exc, dns.resolver.NXDOMAIN):
        return "NXDOMAIN (name does not exist)"
    if isinstance(exc, dns.resolver.NoAnswer):
        return "no records of that type (NOERROR, empty answer)"
    if isinstance(exc, dns.resolver.NoNameservers):
        return f"no nameserver gave a usable answer (SERVFAIL or refused): {exc}"
    if isinstance(exc, dns.exception.Timeout):
        return "timed out"
    return f"{type(exc).__name__}: {exc}"


def dns_lookup(name: str, record_type: str | None, cfg: LookupConfig) -> str:
    """Resolve one record type for one name. A PTR query accepts an IP address."""
    rdtype = validate_record_type(record_type)
    try:
        address = validate_ip(name)
    except ValueError:
        address = None
    if address is not None:
        if rdtype != "PTR":
            raise ValueError(f"{address} is an IP address; use reverse_dns or record_type PTR")
        qname = dns.reversename.from_address(str(address))
    else:
        qname = dns.name.from_text(validate_hostname(name))

    header = f"{rdtype} {qname.to_text()} via {resolver_description(cfg)}"
    try:
        answer = _resolver(cfg).resolve(qname, rdtype, search=False)
    except dns.exception.DNSException as exc:
        return f"{header}\n{_dns_error(exc)}"
    lines = [header]
    if answer.canonical_name != qname:
        lines.append(f"canonical name (via CNAME): {answer.canonical_name.to_text()}")
    if answer.rrset is not None:
        lines.extend(answer.rrset.to_text().splitlines())
    return _truncate("\n".join(lines))


def reverse_dns(ip: str, cfg: LookupConfig) -> str:
    """PTR lookup plus a forward check of every returned name.

    A PTR record is set by whoever controls the reverse zone and can claim any name,
    so a name only counts as confirmed if it resolves back to the same address.
    """
    address = validate_ip(ip)
    resolver = _resolver(cfg)
    qname = dns.reversename.from_address(str(address))
    header = f"PTR {qname.to_text()} via {resolver_description(cfg)}"
    try:
        answer = resolver.resolve(qname, "PTR", search=False)
    except dns.exception.DNSException as exc:
        return f"{header}\n{address}: no PTR name: {_dns_error(exc)}"

    forward_type = "A" if address.version == 4 else "AAAA"
    lines = [header]
    for rdata in list(answer)[:MAX_PTR_NAMES]:
        target = rdata.target
        try:
            forward = resolver.resolve(target, forward_type, search=False)
            addresses = {ipaddress.ip_address(r.address) for r in forward}
            if address in addresses:
                status = "forward-confirmed"
            else:
                listed = ", ".join(sorted(str(a) for a in addresses))
                status = f"NOT forward-confirmed: {forward_type} records are {listed}"
        except dns.exception.DNSException as exc:
            status = f"NOT forward-confirmed: {forward_type} lookup failed: {_dns_error(exc)}"
        lines.append(f"{address} -> {target.to_text()}  [{status}]")
    if len(answer) > MAX_PTR_NAMES:
        lines.append(f"... [{len(answer) - MAX_PTR_NAMES} more PTR names not checked]")
    return _truncate("\n".join(lines))


# -- RDAP --------------------------------------------------------------------------


class RedirectRefused(Exception):
    """A server redirected to a URL outside the approved set; it was not contacted."""


def _origin(url: httpx.URL | str) -> tuple[str, int | None] | None:
    """(host, port) of an HTTPS URL, or None for anything else."""
    parsed = httpx.URL(url)
    if parsed.scheme != "https" or not parsed.host:
        return None
    return parsed.host.lower(), parsed.port


def _get_https(
    client: httpx.Client,
    url: str,
    allowed: frozenset[tuple[str, int | None]],
) -> httpx.Response:
    """GET `url`, following redirects only to HTTPS origins in `allowed`.

    The client must not follow redirects itself: every hop is checked here before
    it is requested, so a refused target never receives the query.
    """
    current = httpx.URL(url)
    for _ in range(MAX_HTTP_REDIRECTS + 1):
        response = client.get(current)
        if not response.is_redirect:
            return response
        target = current.join(response.headers["location"])
        if _origin(target) not in allowed:
            raise RedirectRefused(
                f"{current.host} redirected to {target}; not followed (only HTTPS redirects "
                "to RDAP servers listed by IANA are followed)"
            )
        current = target
    raise RedirectRefused(f"more than {MAX_HTTP_REDIRECTS} redirects starting at {url}")


def _cached_bootstrap(registry: str, allow_stale: bool = False) -> list[Any] | None:
    """The cached bootstrap services, without touching the network."""
    with _bootstrap_lock:
        cached = _bootstrap_cache.get(registry)
    if cached is None:
        return None
    if not allow_stale and time.monotonic() - cached[0] >= _BOOTSTRAP_TTL:
        return None
    return cached[1]


def _bootstrap(registry: str, timeout: float) -> list[Any]:
    """IANA's RDAP bootstrap services for one registry type, cached for a day.

    Fetching it reveals nothing about the target: the whole file is downloaded.
    It is still an outside request, so it only happens after the operator approved
    a lookup (see `prepare_lookup`).
    """
    cached = _cached_bootstrap(registry)
    if cached is not None:
        return cached
    now = time.monotonic()
    url = IANA_BOOTSTRAP[registry]
    with httpx.Client(timeout=timeout, headers=_HTTP_HEADERS, follow_redirects=False) as client:
        try:
            response = _get_https(client, url, frozenset({_origin(url)}))
        except RedirectRefused as exc:
            raise ValueError(f"RDAP bootstrap download refused: {exc}") from None
    response.raise_for_status()
    services = response.json().get("services")
    if not isinstance(services, list):
        raise ValueError(f"malformed RDAP bootstrap file {IANA_BOOTSTRAP[registry]}")
    with _bootstrap_lock:
        _bootstrap_cache[registry] = (now, services)
    return services


def _pick_url(urls: Any) -> str | None:
    if not isinstance(urls, list):
        return None
    candidates = [u for u in urls if isinstance(u, str) and u.startswith("https://")]
    if not candidates:
        return None
    url = candidates[0]
    return url if url.endswith("/") else url + "/"


def _match_service(target: RdapTarget, services: list[Any]) -> str | None:
    best: tuple[int, str] | None = None
    for service in services:
        if not (isinstance(service, list) and len(service) >= 2 and isinstance(service[0], list)):
            continue
        url = _pick_url(service[1])
        if url is None:
            continue
        for entry in service[0]:
            if not isinstance(entry, str):
                continue
            score = _match_score(target, entry)
            if score is not None and (best is None or score > best[0]):
                best = (score, url)
    return best[1] if best else None


def _match_score(target: RdapTarget, entry: str) -> int | None:
    """How specifically a bootstrap entry covers the target; None if it does not."""
    if target.kind == "domain":
        suffix = entry.lower().strip(".")
        if target.value == suffix or target.value.endswith("." + suffix):
            return suffix.count(".") + 1
        return None
    if target.kind == "ip":
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            return None
        return network.prefixlen if ipaddress.ip_address(target.value) in network else None
    low, _, high = entry.partition("-")
    try:
        start, end = int(low), int(high or low)
    except ValueError:
        return None
    number = int(target.value)
    return -(end - start) if start <= number <= end else None


def rdap_origins(services: list[Any]) -> frozenset[tuple[str, int | None]]:
    """Every HTTPS origin the bootstrap services list: the only redirect targets allowed."""
    origins: set[tuple[str, int | None]] = set()
    for service in services:
        if not (isinstance(service, list) and len(service) >= 2 and isinstance(service[1], list)):
            continue
        for url in service[1]:
            if isinstance(url, str):
                try:
                    origin = _origin(url)
                except httpx.InvalidURL:
                    continue
                if origin is not None:
                    origins.add(origin)
    return frozenset(origins)


def rdap_server(target: RdapTarget, services: list[Any]) -> str:
    """Base URL of the RDAP service responsible for `target`."""
    url = _match_service(target, services)
    if url is None:
        what = f"TLD .{target.value.rsplit('.', 1)[-1]}" if target.kind == "domain" else target.value
        raise ValueError(
            f"no RDAP service is registered for {what}; the registry may only offer "
            "port-43 whois, which this tool does not use (try dns_lookup NS/SOA instead)"
        )
    return url


def _domain_candidates(name: str) -> list[str]:
    """The name, then its parents down to two labels: RDAP only knows registered domains."""
    labels = name.split(".")
    return [".".join(labels[i:]) for i in range(0, max(1, len(labels) - 1))][:4]


def whois_lookup(target: str, cfg: LookupConfig, server: str | None = None) -> str:
    """RDAP lookup of a public IP, AS number or domain.

    `server` is the RDAP base URL the operator approved (see `prepare_lookup`); it is
    used even if the bootstrap cache has expired since. Without it, the bootstrap
    file is downloaded first and the server picked from it. Redirects are followed
    only over HTTPS to servers the bootstrap file lists.
    """
    parsed = parse_whois_target(target)
    services = _cached_bootstrap(parsed.registry, allow_stale=server is not None)
    if services is None:
        services = _bootstrap(parsed.registry, cfg.timeout_seconds)
    allowed = rdap_origins(services)
    if server is None:
        base = rdap_server(parsed, services)
    else:
        if _origin(server) not in allowed:
            raise ValueError(f"{server} is not an RDAP server listed by IANA")
        base = server
    queries = _domain_candidates(parsed.value) if parsed.kind == "domain" else [parsed.value]

    with httpx.Client(
        timeout=cfg.timeout_seconds, headers=_HTTP_HEADERS, follow_redirects=False
    ) as client:
        for index, query in enumerate(queries):
            url = f"{base}{parsed.kind}/{quote(query, safe='')}"
            try:
                response = _get_https(client, url, allowed)
            except RedirectRefused as exc:
                return f"ERROR: {exc}"
            if response.status_code != 404 or index == len(queries) - 1:
                break

    if response.status_code == 404:
        return f"RDAP: {parsed.value} is not registered at {base} (HTTP 404)"
    if response.status_code == 429:
        return f"ERROR: RDAP server {base} is rate-limiting requests (HTTP 429); try later"
    if response.status_code >= 400:
        return f"ERROR: RDAP server returned HTTP {response.status_code} for {url}"
    try:
        data = response.json()
    except ValueError:
        return f"ERROR: RDAP server {base} returned something that is not JSON"
    if not isinstance(data, dict):
        return f"ERROR: RDAP server {base} returned an unexpected JSON document"
    text = format_rdap(data, str(response.url))
    if query != parsed.value:
        text = f"({parsed.value} itself is not registered; showing parent domain {query})\n{text}"
    return _truncate(text)


def _clean(value: Any) -> str:
    text = " ".join(str(value).split())
    if len(text) > MAX_RDAP_VALUE_LEN:
        text = text[: MAX_RDAP_VALUE_LEN - 1] + "…"
    return text


def _vcard(entity: dict[str, Any]) -> dict[str, str]:
    card = entity.get("vcardArray")
    if not (isinstance(card, list) and len(card) == 2 and isinstance(card[1], list)):
        return {}
    fields: dict[str, str] = {}
    for prop in card[1]:
        if not (isinstance(prop, list) and len(prop) >= 4 and isinstance(prop[0], str)):
            continue
        key, params, value = prop[0], prop[1], prop[3]
        if key == "adr":
            country = None
            if isinstance(value, list) and len(value) >= 7 and value[6]:
                country = value[6]
            elif isinstance(params, dict) and params.get("cc"):
                country = params["cc"]
            if country and "country" not in fields:
                fields["country"] = _clean(country)
            continue
        if key not in ("fn", "org", "email", "tel") or key in fields:
            continue
        if isinstance(value, list):
            value = " ".join(str(v) for v in value if v)
        if value:
            fields[key] = _clean(value)
    return fields


def _entities(data: dict[str, Any], depth: int = 0) -> list[str]:
    lines: list[str] = []
    entities = data.get("entities")
    if depth > 3 or not isinstance(entities, list):
        return lines
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = entity.get("roles")
        role_text = ", ".join(_clean(r) for r in roles) if isinstance(roles, list) else "contact"
        card = _vcard(entity)
        parts = [card.get("fn") or _clean(entity.get("handle") or "(no name published)")]
        if card.get("org") and card.get("org") != parts[0]:
            parts.append(f"({card['org']})")
        if card.get("email"):
            parts.append(f"<{card['email']}>")
        if card.get("tel"):
            parts.append(f"tel {card['tel']}")
        if card.get("country"):
            parts.append(f"country {card['country']}")
        if entity.get("handle") and card.get("fn"):
            parts.append(f"handle {_clean(entity['handle'])}")
        public_ids = entity.get("publicIds")
        if isinstance(public_ids, list):
            for pid in public_ids:
                if isinstance(pid, dict) and pid.get("identifier"):
                    parts.append(f"{_clean(pid.get('type', 'id'))} {_clean(pid['identifier'])}")
        lines.append(f"{'  ' * depth}  - {role_text}: {' '.join(parts)}")
        lines.extend(_entities(entity, depth + 1))
    return lines


def format_rdap(data: dict[str, Any], url: str) -> str:
    """The investigation-relevant fields of an RDAP response, one per line."""
    lines = [f"RDAP {url}"]

    def add(label: str, value: Any) -> None:
        if value not in (None, "", []):
            lines.append(f"{label}: {_clean(value)}")

    object_class = data.get("objectClassName")
    add("object", object_class)
    add("handle", data.get("handle"))
    add("name", data.get("ldhName") or data.get("name"))
    if data.get("unicodeName") and data.get("unicodeName") != data.get("ldhName"):
        add("unicode name", data.get("unicodeName"))
    if data.get("ldhName") and data.get("name"):
        add("network name", data.get("name"))

    if object_class == "ip network":
        if data.get("startAddress"):
            add("range", f"{data.get('startAddress')} - {data.get('endAddress')}")
        cidrs = data.get("cidr0_cidrs")
        if isinstance(cidrs, list):
            prefixes = [
                f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}"
                for c in cidrs
                if isinstance(c, dict)
            ]
            add("cidr", ", ".join(prefixes))
        add("parent", data.get("parentHandle"))
        origins = data.get("arin_originas0_originautnums")
        if isinstance(origins, list):
            add("origin AS", ", ".join(f"AS{o}" for o in origins))
    if object_class == "autnum" and data.get("startAutnum") is not None:
        start, end = data.get("startAutnum"), data.get("endAutnum")
        add("AS range", f"AS{start}" if start == end or end is None else f"AS{start} - AS{end}")
    add("type", data.get("type"))
    add("country", data.get("country"))

    status = data.get("status")
    if isinstance(status, list):
        add("status", ", ".join(str(s) for s in status))

    nameservers = data.get("nameservers")
    if isinstance(nameservers, list):
        names = [_clean(ns.get("ldhName")) for ns in nameservers if isinstance(ns, dict) and ns.get("ldhName")]
        add("nameservers", ", ".join(names))
    secure_dns = data.get("secureDNS")
    if isinstance(secure_dns, dict) and "delegationSigned" in secure_dns:
        add("DNSSEC signed", secure_dns.get("delegationSigned"))

    events = data.get("events")
    if isinstance(events, list):
        event_lines = [
            f"  {_clean(e.get('eventAction'))}: {_clean(e.get('eventDate'))}"
            for e in events
            if isinstance(e, dict) and e.get("eventAction") and e.get("eventDate")
        ]
        if event_lines:
            lines.append("events:")
            lines.extend(event_lines)

    entity_lines = _entities(data)
    if entity_lines:
        lines.append("contacts:")
        lines.extend(entity_lines[:MAX_RDAP_ENTITIES])
        if len(entity_lines) > MAX_RDAP_ENTITIES:
            lines.append(f"  ... [{len(entity_lines) - MAX_RDAP_ENTITIES} more contacts omitted]")
    add("port43 whois", data.get("port43"))
    return "\n".join(lines)


# -- approval ----------------------------------------------------------------------


def prepare_lookup(
    name: str,
    arguments: dict[str, Any],
    cfg: LookupConfig,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Validate a lookup and describe it for the operator's approval prompt.

    Returns `(call_arguments, shown)` like `registry.prepare_approval`. The call
    arguments are the normalised values, so the operator approves exactly what will
    be sent. Raises ValueError for unusable input; the operator is then not asked.
    """
    if name == "dns_lookup":
        rdtype = validate_record_type(arguments.get("record_type"))
        raw = arguments.get("name")
        try:
            target = str(validate_ip(raw))
        except ValueError:
            target = validate_hostname(raw)
        if rdtype != "PTR" and _is_ip(target):
            raise ValueError(f"{target} is an IP address; use reverse_dns or record_type PTR")
        return (
            {"name": target, "record_type": rdtype},
            {
                "runs_on": RUNS_ON,
                "query": f"{rdtype} {target}",
                "contacts": resolver_description(cfg)
                + "; recursion reaches the authoritative nameservers of the queried zone",
            },
        )
    if name == "reverse_dns":
        address = str(validate_ip(arguments.get("ip")))
        return (
            {"ip": address},
            {
                "runs_on": RUNS_ON,
                "query": f"PTR {address}, then A/AAAA of every returned name",
                "contacts": resolver_description(cfg)
                + "; recursion reaches the nameservers of the reverse zone and of the returned names",
            },
        )
    if name == "whois_lookup":
        target = parse_whois_target(arguments.get("target"))
        query = f"RDAP {target.kind} {target.value}"
        if target.kind == "domain" and target.value.count(".") > 1:
            query += " (parent domains are tried if it is not registered)"
        redirects = "redirects are followed only over HTTPS to other RDAP servers listed by IANA"
        # Nothing is fetched before approval. With a cached bootstrap file the
        # registry is named and pinned; otherwise the download itself is disclosed.
        services = _cached_bootstrap(target.registry)
        if services is None:
            return (
                {"target": target.value},
                {
                    "runs_on": RUNS_ON,
                    "query": query,
                    "contacts": (
                        f"{urlparse(IANA_BOOTSTRAP[target.registry]).hostname} over HTTPS "
                        "(IANA bootstrap file, downloaded whole, reveals no target), then "
                        f"the RDAP server it lists for the target; {redirects}"
                    ),
                },
            )
        server = rdap_server(target, services)
        return (
            {"target": target.value, "server": server},
            {
                "runs_on": RUNS_ON,
                "query": query,
                "contacts": f"{urlparse(server).hostname} over HTTPS; {redirects}",
            },
        )
    raise ValueError(f"not a lookup tool: {name}")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True
