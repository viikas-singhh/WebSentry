"""
SSRF Protection and IP safety validator for SECORA.
Blocks private networks, loopback addresses, cloud metadata endpoints, and reserved ranges.
"""

import ipaddress
import os
import socket
from urllib.parse import urlparse
from typing import Tuple, Optional, List


DISALLOWED_IPV4_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),          # Current network
    ipaddress.ip_network("10.0.0.0/8"),         # Private
    ipaddress.ip_network("100.64.0.0/10"),      # Carrier-grade NAT
    ipaddress.ip_network("127.0.0.0/8"),        # Loopback
    ipaddress.ip_network("169.254.0.0/16"),     # Link-local / AWS metadata
    ipaddress.ip_network("172.16.0.0/12"),      # Private
    ipaddress.ip_network("192.0.0.0/24"),       # IETF Protocol Assignments
    ipaddress.ip_network("192.0.2.0/24"),       # TEST-NET-1
    ipaddress.ip_network("192.168.0.0/16"),     # Private
    ipaddress.ip_network("198.18.0.0/15"),      # Network benchmark
    ipaddress.ip_network("198.51.100.0/24"),    # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),     # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),        # Multicast
    ipaddress.ip_network("240.0.0.0/4"),        # Reserved
    ipaddress.ip_network("255.255.255.255/32"), # Broadcast
]

DISALLOWED_IPV6_NETWORKS = [
    ipaddress.ip_network("::1/128"),            # Loopback
    ipaddress.ip_network("::/128"),             # Unspecified
    ipaddress.ip_network("::ffff:0:0/96"),      # IPv4-mapped
    ipaddress.ip_network("100::/64"),           # Discard-only
    ipaddress.ip_network("2001::/23"),          # IETF Protocol
    ipaddress.ip_network("2001:db8::/32"),      # Documentation
    ipaddress.ip_network("fc00::/7"),           # Unique local (private)
    ipaddress.ip_network("fe80::/10"),          # Link-local
    ipaddress.ip_network("ff00::/8"),           # Multicast
]

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.internal",
    "instance-data",
}


def is_ip_allowed(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, allow_private: bool = False) -> bool:
    """
    Check if an IP address is publicly routable and safe to scan.
    """
    if allow_private:
        # If explicitly allowed in dev/test mode, allow private/loopback, but keep cloud metadata blocked
        if str(ip) in ("169.254.169.254",):
            return False
        return True

    # Reject standard private/loopback/multicast
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return False

    # Check explicit network blocklists
    if isinstance(ip, ipaddress.IPv4Address):
        for net in DISALLOWED_IPV4_NETWORKS:
            if ip in net:
                return False
    elif isinstance(ip, ipaddress.IPv6Address):
        for net in DISALLOWED_IPV6_NETWORKS:
            if ip in net:
                return False

    return True


def resolve_and_validate_host(hostname: str, allow_private: bool = False) -> Tuple[bool, Optional[str], List[str]]:
    """
    Resolves hostname to IP addresses and verifies none are prohibited.
    Returns: (is_safe, error_reason, list_of_resolved_ips)
    """
    clean_host = hostname.strip().lower()
    
    if clean_host in BLOCKED_HOSTNAMES and not allow_private:
        return False, f"Target hostname '{hostname}' is blocked for SSRF protection", []

    # Check if hostname itself is directly an IP literal
    try:
        ip_obj = ipaddress.ip_address(clean_host)
        if not is_ip_allowed(ip_obj, allow_private=allow_private):
            return False, f"Target IP address '{ip_obj}' is in a private, reserved, or prohibited range", [str(ip_obj)]
        return True, None, [str(ip_obj)]
    except ValueError:
        pass  # It's a standard domain name, proceed to DNS resolution

    try:
        addr_info = socket.getaddrinfo(clean_host, None)
        resolved_ips: List[str] = []
        for entry in addr_info:
            sockaddr = entry[4]
            ip_str = sockaddr[0]
            if ip_str not in resolved_ips:
                resolved_ips.append(ip_str)

        if not resolved_ips:
            return False, f"Could not resolve hostname '{hostname}'", []

        for ip_str in resolved_ips:
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                if not is_ip_allowed(ip_obj, allow_private=allow_private):
                    return False, f"Resolved IP '{ip_str}' for host '{hostname}' is private or prohibited", resolved_ips
            except ValueError:
                return False, f"Invalid resolved IP '{ip_str}'", resolved_ips

        return True, None, resolved_ips

    except socket.gaierror as e:
        return False, f"DNS resolution failed for '{hostname}': {str(e)}", []
    except Exception as e:
        return False, f"Host validation error: {str(e)}", []


def validate_target_url(url: str, allow_private: bool = False) -> Tuple[bool, Optional[str], Optional[str]]:
    """
    Validates scheme, hostname, and resolved IP of target URL.
    Returns: (is_valid, error_reason, normalized_url)
    """
    if not url or not isinstance(url, str):
        return False, "Target URL must be a non-empty string", None

    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()

    if scheme not in ("http", "https"):
        return False, f"Unsupported scheme '{scheme}'. Only HTTP and HTTPS are permitted", None

    if not parsed.netloc:
        return False, "Target URL missing hostname", None

    hostname = parsed.hostname
    if not hostname:
        return False, "Invalid URL hostname", None

    # Enforce allowed ports (HTTP 80, HTTPS 443, or standard dev ports 3000, 8000, 8080 if private allowed)
    port = parsed.port
    if port is not None and port not in (80, 443, 8080, 8000, 3000, 5000, 8443):
        return False, f"Port {port} is not permitted in scan scope", None

    is_safe, error_msg, _ = resolve_and_validate_host(hostname, allow_private=allow_private)
    if not is_safe:
        return False, error_msg, None

    # Normalization: ensure trailing slash on path if empty, keep query if present
    path = parsed.path if parsed.path else "/"
    port_str = f":{port}" if port and ((scheme == "http" and port != 80) or (scheme == "https" and port != 443)) else ""
    normalized = f"{scheme}://{hostname}{port_str}{path}"
    if parsed.query:
        normalized += f"?{parsed.query}"

    return True, None, normalized
