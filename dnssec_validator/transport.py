"""Thin DNS transport layer.

Every component talks to the network through :class:`DNSClient` so that the
target nameserver, port, timeout and DNSSEC flags are configured in one place
and can be pointed at a public resolver (8.8.8.8), an authoritative server, a
SEED-lab container, or a local tampered server without changing any logic.
"""

from __future__ import annotations

import socket
from typing import Iterable, Optional, Union

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rdataclass
import dns.rdatatype
import dns.rrset

DEFAULT_RESOLVER = "8.8.8.8"
DEFAULT_TIMEOUT = 5.0
EDNS_PAYLOAD = 4096

NameLike = Union[str, dns.name.Name]
TypeLike = Union[str, int, dns.rdatatype.RdataType]


class QueryError(RuntimeError):
    """Raised when a nameserver could not be reached or returned garbage."""


def to_name(name: NameLike) -> dns.name.Name:
    if isinstance(name, dns.name.Name):
        return name
    return dns.name.from_text(name)


def to_rdtype(rtype: TypeLike) -> dns.rdatatype.RdataType:
    if isinstance(rtype, str):
        return dns.rdatatype.from_text(rtype.upper())
    return dns.rdatatype.RdataType(rtype)


class DNSClient:
    """Sends DNSSEC-aware queries (DO bit set) with UDP -> TCP fallback."""

    def __init__(
        self,
        nameserver: str = DEFAULT_RESOLVER,
        port: int = 53,
        timeout: float = DEFAULT_TIMEOUT,
        retries: int = 0,
    ) -> None:
        self.nameserver = nameserver
        self.port = port
        self.timeout = timeout
        self.retries = retries

    # ------------------------------------------------------------------ #
    def query(
        self,
        name: NameLike,
        rtype: TypeLike,
        nameserver: Optional[str] = None,
        port: Optional[int] = None,
        recursion_desired: bool = True,
        want_dnssec: bool = True,
    ) -> dns.message.Message:
        """Send one query and return the parsed response.

        The DO bit is always set so that RRSIG / NSEC / NSEC3 / DS records are
        returned. If UDP is truncated (or fails) the query is retried over TCP.
        """
        server = nameserver or self.nameserver
        port = port or self.port
        request = dns.message.make_query(
            to_name(name), to_rdtype(rtype), want_dnssec=want_dnssec, payload=EDNS_PAYLOAD
        )
        if not recursion_desired:
            request.flags &= ~dns.flags.RD

        last_error: Optional[Exception] = None
        for attempt in range(self.retries + 1):
            try:
                response = dns.query.udp(request, server, port=port, timeout=self.timeout)
                if response.flags & dns.flags.TC:
                    response = dns.query.tcp(request, server, port=port, timeout=self.timeout)
                return response
            except dns.exception.Timeout as exc:
                # A silent server is most likely unreachable; do not burn another timeout on TCP
                # unless this is the last attempt.
                last_error = exc
                if attempt < self.retries:
                    continue
            except (OSError, socket.error, dns.query.BadResponse) as exc:
                last_error = exc
            try:
                return dns.query.tcp(request, server, port=port, timeout=self.timeout)
            except Exception as tcp_exc:  # pragma: no cover - depends on network
                last_error = tcp_exc
        raise QueryError(f"query {to_name(name)} {dns.rdatatype.to_text(to_rdtype(rtype))} "
                         f"@{server}:{port} failed: {last_error}")

    def query_any(
        self,
        name: NameLike,
        rtype: TypeLike,
        servers: Iterable[str],
        recursion_desired: bool = False,
    ) -> "tuple[dns.message.Message, str]":
        """Try several servers in turn; return the first response and its address."""
        errors = []
        for server in servers:
            try:
                return self.query(name, rtype, nameserver=server, recursion_desired=recursion_desired), server
            except QueryError as exc:
                errors.append(str(exc))
        raise QueryError("no server answered: " + "; ".join(errors[:3]))


# ---------------------------------------------------------------------- #
# Helpers for pulling RRsets out of a response
# ---------------------------------------------------------------------- #

def get_rrset(
    message: dns.message.Message,
    name: NameLike,
    rtype: TypeLike,
    covers: TypeLike = dns.rdatatype.NONE,
    sections: Iterable[str] = ("answer", "authority"),
) -> Optional[dns.rrset.RRset]:
    """Return the RRset ``name``/``rtype`` from the given sections, or None."""
    qname = to_name(name)
    rdtype = to_rdtype(rtype)
    covers = to_rdtype(covers)
    # Linear scan rather than Message.get_rrset(): the latter consults an index that is
    # not maintained for RRsets appended to a message built in memory (tests, local server).
    for section_name in sections:
        for rrset in getattr(message, section_name):
            if rrset.name == qname and rrset.rdclass == dns.rdataclass.IN \
                    and rrset.rdtype == rdtype and rrset.covers == covers:
                return rrset
    return None


def get_rrsig(
    message: dns.message.Message,
    name: NameLike,
    covers: TypeLike,
    sections: Iterable[str] = ("answer", "authority"),
) -> Optional[dns.rrset.RRset]:
    """Return the RRSIG RRset that covers ``name``/``covers``."""
    return get_rrset(message, name, dns.rdatatype.RRSIG, covers=covers, sections=sections)


def rrsets_of_type(message: dns.message.Message, rtype: TypeLike, section: str = "authority"):
    """All RRsets of a given type in one section (e.g. every NSEC3 in authority)."""
    rdtype = to_rdtype(rtype)
    return [rr for rr in getattr(message, section) if rr.rdtype == rdtype]


def rrset_to_text(rrset: Optional[dns.rrset.RRset]) -> list:
    if rrset is None:
        return []
    return [rd.to_text() for rd in rrset]
