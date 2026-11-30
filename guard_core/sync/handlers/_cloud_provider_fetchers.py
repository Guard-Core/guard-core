import ipaddress
import logging

from guard_core.sync._utils.sensitive_names import (
    masking_tracebacks,
    redacted_exception_text,
)
from guard_core.sync.handlers._cloud_prefix_parse import (
    log_rejected_prefixes,
    parse_prefix_or_note,
)
from guard_core.sync.handlers._cloud_range_urls import (
    AWS_RANGES_URL,
    DIGITALOCEAN_RANGES_URL,
    GCP_RANGES_URL,
    LINODE_RANGES_URL,
    VULTR_RANGES_URL,
)
from guard_core.sync.handlers._cloud_total_deadline import get_within_total

logger = masking_tracebacks(logging.getLogger("guard_core.sync.handlers.cloud"))


def fetch_aws_ip_ranges() -> tuple[
    set[ipaddress.IPv4Network | ipaddress.IPv6Network], dict[str, str]
]:
    import requests

    try:
        with requests.Session() as session:
            response = get_within_total(session, AWS_RANGES_URL, 10)
            response.raise_for_status()
            data = response.json()
        networks: set[ipaddress.IPv4Network | ipaddress.IPv6Network] = set()
        regions: dict[str, str] = {}
        rejected: list[str] = []
        for ip_range in data["prefixes"]:
            if ip_range.get("service") != "AMAZON":
                continue
            network = parse_prefix_or_note(
                str(ip_range.get("ip_prefix")), "AWS", rejected
            )
            if network is None:
                continue
            networks.add(network)
            region = ip_range.get("region")
            if region:
                regions[str(network)] = region
        log_rejected_prefixes("AWS", rejected)
        return networks, regions
    except Exception as e:
        logger.error(f"Failed to fetch AWS IP ranges: {redacted_exception_text(e)}")
        return set(), {}


def fetch_gcp_ip_ranges() -> tuple[
    set[ipaddress.IPv4Network | ipaddress.IPv6Network], dict[str, str]
]:
    import requests

    try:
        with requests.Session() as session:
            response = get_within_total(session, GCP_RANGES_URL, 10)
            response.raise_for_status()
            data = response.json()
        networks: set[ipaddress.IPv4Network | ipaddress.IPv6Network] = set()
        regions: dict[str, str] = {}
        rejected: list[str] = []
        for ip_range in data["prefixes"]:
            prefix = ip_range.get("ipv4Prefix") or ip_range.get("ipv6Prefix")
            if not prefix:
                continue
            network = parse_prefix_or_note(prefix, "GCP", rejected)
            if network is None:
                continue
            networks.add(network)
            scope = ip_range.get("scope")
            if scope:
                regions[str(network)] = scope
        log_rejected_prefixes("GCP", rejected)
        return networks, regions
    except Exception as e:
        logger.error(f"Failed to fetch GCP IP ranges: {redacted_exception_text(e)}")
        return set(), {}


def _fetch_csv_prefix_networks(
    url: str,
) -> set[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    import requests

    with requests.Session() as session:
        response = get_within_total(session, url, 10)
        response.raise_for_status()
        body = response.text

    networks: set[ipaddress.IPv4Network | ipaddress.IPv6Network] = set()
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        prefix = line.split(",", 1)[0].strip()
        if not prefix:
            continue
        try:
            networks.add(ipaddress.ip_network(prefix))
        except ValueError:
            continue
    return networks


def fetch_digitalocean_ip_ranges() -> set[
    ipaddress.IPv4Network | ipaddress.IPv6Network
]:
    try:
        return _fetch_csv_prefix_networks(DIGITALOCEAN_RANGES_URL)
    except Exception as e:
        logger.error(
            f"Failed to fetch DigitalOcean IP ranges: {redacted_exception_text(e)}"
        )
        return set()


def fetch_linode_ip_ranges() -> set[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    try:
        return _fetch_csv_prefix_networks(LINODE_RANGES_URL)
    except Exception as e:
        logger.error(f"Failed to fetch Linode IP ranges: {redacted_exception_text(e)}")
        return set()


def fetch_vultr_ip_ranges() -> set[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    import requests

    try:
        with requests.Session() as session:
            response = get_within_total(session, VULTR_RANGES_URL, 10)
            response.raise_for_status()
            data = response.json()

        networks: set[ipaddress.IPv4Network | ipaddress.IPv6Network] = set()
        for entry in data.get("subnets", []):
            prefix = entry.get("ip_prefix")
            if not prefix:
                continue
            try:
                networks.add(ipaddress.ip_network(prefix))
            except ValueError:
                continue
        return networks
    except Exception as e:
        logger.error(f"Failed to fetch Vultr IP ranges: {redacted_exception_text(e)}")
        return set()
