from unittest.mock import Mock

import pytest

from guard_core.exceptions import GeoDatabaseLoadError, GeoLookupFailedError
from guard_core.sync.core.checks.helpers import (
    country_access_without_failure,
    country_without_failure,
)
from guard_core.sync.core.checks.implementations.ip_security import (
    _classify_route_ip_denial,
)
from guard_core.sync.decorators.base import RouteConfig

CLIENT = "198.51.100.7"
FAILURES = [GeoLookupFailedError, GeoDatabaseLoadError]


def _handler_that(country: str | None = None, fails: type | None = None) -> Mock:
    handler = Mock()
    if fails is None:
        handler.get_country.return_value = country
    else:
        handler.get_country.side_effect = fails("no answer")
    return handler


@pytest.mark.parametrize("failure", FAILURES)
def test_a_failed_lookup_is_no_country_for_a_caller_that_only_classifies(
    failure: type,
) -> None:
    assert country_without_failure(_handler_that(fails=failure), CLIENT) is None
    assert country_without_failure(_handler_that(country="FR"), CLIENT) == "FR"


@pytest.mark.parametrize("failure", FAILURES)
def test_a_failed_lookup_is_no_verdict_on_a_route_country_rule_for_a_prematch(
    failure: type,
) -> None:
    route = RouteConfig()
    route.blocked_countries = ["FR"]

    assert (
        country_access_without_failure(CLIENT, route, _handler_that(fails=failure))
        is None
    )
    assert (
        country_access_without_failure(CLIENT, route, _handler_that(country="FR"))
        is False
    )


@pytest.mark.parametrize("failure", FAILURES)
def test_a_denial_whose_country_lookup_fails_is_still_classified_by_its_rule(
    failure: type,
) -> None:
    route = RouteConfig()
    route.blocked_countries = ["FR"]

    assert _classify_route_ip_denial(
        route, _handler_that(fails=failure), CLIENT, False
    ) == ("allow_countries", "country_restriction")
    assert _classify_route_ip_denial(
        route, _handler_that(country="FR"), CLIENT, False
    ) == ("block_countries", "country_restriction")


def test_a_denial_on_a_route_country_rule_without_a_geo_handler_is_classified() -> None:
    route = RouteConfig()
    route.blocked_countries = ["FR"]

    assert _classify_route_ip_denial(route, None, CLIENT, False) == (
        "allow_countries",
        "country_restriction",
    )
