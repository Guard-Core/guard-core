"""D-349 option B (row 6.1112 b): a single ``../`` step toward a ``.crt`` or ``.cer``
file is flagged only beside a private, secret(s), key(s), credential(s), keystore or
backup directory, with the same verdict in the url path, the query and the body (the
header stays as v4.4.0, clean).

The payloads are critic25's sets (WP836): 18 attack payloads and the 25 benign
certificate links that adding ``.crt`` and ``.cer`` outright would flag. Payloads
v4.4.0 already flagged (the seven under ``../../``) must stay flagged (D-74); the
one payload option B misses is pinned as the documented miss, and v4.4.0 misses it
too.
"""

from collections.abc import Iterator

import pytest

from guard_core.handlers.suspatterns_handler import SusPatternsManager
from guard_core.models import SecurityConfig

CONTEXTS = ("url_path", "query_param", "request_body")

DOCUMENTED_MISS = "../etc/nginx/ssl/example.com.crt"

ATTACK_FLAGGED_ONLY_BY_THE_RULE = [
    "../ssl/private/server.crt",
    "../keys/tls.crt",
    "../secrets/tls.crt",
    "../kube/secrets/apiserver.crt",
    "../private/client.cer",
    "..\\private\\server.crt",
    "../credentials/client.cer",
    "../backup/server-key.crt",
    "../keystore/tls.crt",
    "../secrets/server.crt",
]

ATTACK_V440_ALREADY_FLAGGED = [
    "../../etc/ssl/private/ssl-cert-snakeoil.crt",
    "../../var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
    "../../run/secrets/tls.crt",
    "../../etc/letsencrypt/live/example.com/privkey.crt",
    "../../root/.ssh/id_rsa.crt",
    "../../etc/kubernetes/pki/ca.crt",
    "../../etc/kubernetes/pki/apiserver-kubelet-client.crt",
]

BENIGN_CERTIFICATE_LINKS = [
    "../certs/ca.crt",
    "../ssl/server.crt",
    "../ssl/ca-chain.cer",
    "../trust/root.cer",
    "../pki/issued/web.crt",
    "../static/downloads/company-root.crt",
    "../conf/ssl/intermediate.cer",
    "../letsencrypt/live/example.com/cert.crt",
    "../ca/lets-encrypt-r3.crt",
    "../docs/root-ca.cer",
    "../tls/ca.crt",
    '<a href="../certs/root.crt">Download the CA</a>',
    "cp ../build/app.crt .",
    "openssl x509 -in ../certs/client.crt -text -noout",
    "curl --cacert ../certs/ca.crt https://x/",
    "see ../trust/ca.cer for the chain",
    '<link rel="ca" href="../pki/ca.cer">',
    "../downloads/Symantec-Root.cer",
    "../certs/DigiCertGlobalRootCA.crt",
    "../assets/certs/isrg-root-x1.crt",
    "../.well-known/ca.crt",
    "..\\certs\\ca.crt",
    "../cacerts/mozilla.crt",
    "../truststore/ca.crt",
    "../config/ca.crt",
    "../a/server.cer",
]


@pytest.fixture(scope="module")
def default_manager() -> Iterator[SusPatternsManager]:
    saved = SusPatternsManager._instance, SusPatternsManager._config
    SusPatternsManager._instance = None
    SusPatternsManager._config = None
    yield SusPatternsManager(SecurityConfig())
    SusPatternsManager._instance, SusPatternsManager._config = saved


async def _flags(manager: SusPatternsManager, text: str, context: str) -> bool:
    result = await manager.detect(
        content=text, ip_address="203.0.113.9", context=context
    )
    return bool(result["is_threat"])


def test_payload_counts_are_the_d349_counts() -> None:
    assert len(ATTACK_FLAGGED_ONLY_BY_THE_RULE) + 1 == 11
    assert len(ATTACK_V440_ALREADY_FLAGGED) == 7
    assert len(BENIGN_CERTIFICATE_LINKS) - 1 == 25


@pytest.mark.asyncio
@pytest.mark.parametrize("context", CONTEXTS)
@pytest.mark.parametrize(
    "payload", ATTACK_FLAGGED_ONLY_BY_THE_RULE + ATTACK_V440_ALREADY_FLAGGED
)
async def test_secret_directory_certificate_is_flagged_everywhere(
    default_manager: SusPatternsManager, payload: str, context: str
) -> None:
    assert await _flags(default_manager, payload, context) is True


@pytest.mark.asyncio
@pytest.mark.parametrize("context", CONTEXTS)
async def test_documented_miss_stays_clean_as_on_v440(
    default_manager: SusPatternsManager, context: str
) -> None:
    assert await _flags(default_manager, DOCUMENTED_MISS, context) is False


@pytest.mark.asyncio
@pytest.mark.parametrize("context", CONTEXTS)
@pytest.mark.parametrize("payload", BENIGN_CERTIFICATE_LINKS)
async def test_public_certificate_link_is_clean_everywhere(
    default_manager: SusPatternsManager, payload: str, context: str
) -> None:
    assert await _flags(default_manager, payload, context) is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload", ATTACK_FLAGGED_ONLY_BY_THE_RULE + BENIGN_CERTIFICATE_LINKS
)
async def test_header_verdict_is_v440s_clean(
    default_manager: SusPatternsManager, payload: str
) -> None:
    assert await _flags(default_manager, payload, "header") is False
