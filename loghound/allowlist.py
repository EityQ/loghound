"""Allow-list of known scanner/admin source addresses.

An allow-list entry is a single IP address (``203.0.113.10``,
``2001:db8::1``) or a CIDR network (``198.51.100.0/24``,
``2001:db8::/32``).  Entries arrive as comma-separated strings from
one or more ``--allowlist`` flags and are validated with the
standard-library ``ipaddress`` module; anything that is not a valid
IP or CIDR network is a usage error, never silently ignored - a
typo'd allow-list that quietly matched nothing (or everything)
would be worse than no allow-list at all.

Matching is exact network membership.  Host bits in a CIDR entry
are normalized away (``198.51.100.7/24`` means ``198.51.100.0/24``),
IPv4 entries never match IPv6 actors and vice versa, and the
unattributed-local-activity actor (no source IP) never matches.
"""

import ipaddress


class Allowlist:
    """Validated set of IP/CIDR networks an operator trusts."""

    def __init__(self, networks):
        self.networks = tuple(networks)

    def __bool__(self):
        return bool(self.networks)

    def __len__(self):
        return len(self.networks)

    @property
    def entries(self):
        """Canonical string form of each entry, in input order."""
        return [str(network) for network in self.networks]

    def match(self, ip):
        """Return the canonical entry matching ``ip``, or None."""
        if not ip:
            return None
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for network in self.networks:
            if address.version == network.version \
                    and address in network:
                return str(network)
        return None

    def __contains__(self, ip):
        return self.match(ip) is not None


def parse_allowlist(values):
    """Build an Allowlist from repeated comma-separated flag values.

    ``values`` is the list collected by ``action="append"`` (or None).
    Raises ValueError with a user-facing message on any invalid or
    empty entry.  Duplicate entries are collapsed, order preserved.
    """
    networks = []
    seen = set()
    for value in values or []:
        for token in value.split(","):
            token = token.strip()
            if not token:
                raise ValueError(
                    "invalid --allowlist value %r: empty entry; "
                    "expected comma-separated IPs/CIDRs like "
                    "203.0.113.10,198.51.100.0/24" % value)
            try:
                network = ipaddress.ip_network(token, strict=False)
            except ValueError:
                raise ValueError(
                    "invalid --allowlist entry %r: not a valid IP "
                    "address or CIDR network" % token)
            if network not in seen:
                seen.add(network)
                networks.append(network)
    return Allowlist(networks)
