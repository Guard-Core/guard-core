"""The SSRF floor: v4.4.0's five rows searched on the text v4.4.0 scanned, after the
URL host check and only while the request is not flagged. Every verdict here is
``is_threat or body_read_error is not None`` (one helper): a body past the inspect cap
is refused through ``body_read_error`` where v4.4.0 passed it."""

import json
import re
import time
from collections.abc import Iterator

import pytest

from guard_core._utils.detection_scan import _whole_value_rows_only
from guard_core._utils.penetration_detection import detect_penetration_attempt
from guard_core.detection_result import DetectionResult
from guard_core.handlers import _suspatterns_ssrf_floor as floor
from guard_core.handlers import _suspatterns_views as views_module
from guard_core.handlers.suspatterns_handler import SusPatternsManager
from guard_core.models import SecurityConfig

CONTEXTS = ("query_param", "request_body", "url_path", "header")

V440_ROW_1 = (
    r"(?:^|\s|/)(?:(?<=://)[^\s/@]*@)?(?:localhost\.?|127\.0\.0\.1|0\.0\.0\.0"
    r"|\[::(?:\d*)\]|\[::ffff:127\.0\.0\.1\]|169\.254(?:\.\d{1,3}){2}"
    r"|192\.168(?:\.\d{1,3}){2}|10(?:\.\d{1,3}){3}"
    r"|172\.(?:1[6-9]|2[0-9]|3[01])(?:\.\d{1,3}){2}|metadata\.google\.internal"
    r"|metadata\.goog|100\.100\.100\.200)(?::\d+)?(?:\s|$|/)"
)
V440_ROWS = (
    V440_ROW_1,
    r"://(?:[^/@\s]*@)?((?:0[xX][0-9a-fA-F]+|0[0-7]+|[1-9]\d*|0)"
    r"(?:\.(?:0[xX][0-9a-fA-F]+|0[0-7]+|[1-9]\d*|0)){0,3})(?=[:/\s]|$)",
    r"(?:file|dict|gopher|jar|tftp)://[^\s]+",
    r"://[^/\s@]*@[^/\s@]*@",
    r"://(?:metadata|instance-data)(?::\d+)?(?:/|\s|$)",
)

# Forms the host check does not read and v4.4.0's first row flags: an octet above 255,
# and a marker that v4.4.0 turned into a space. Recorded flagged in all four contexts
# on v4.4.0 (the probe in the WP861 folder).
FLOOR_ONLY = [
    "10.0.0.256",
    "x 172.16.0.256",
    "172.20.0.300/",
    "192.168.1.256:80",
    "169.254.169.999",
    "--10.0.0.256",
    "a --10.0.0.256 b",
    "/*x*/10.0.0.256",
    "http://192.168.0.999/x",
]

# Clean on v4.4.0, f5e81ca9 and this tree (critic class 3): the floor adds nothing.
CLEAN_ON_EVERY_TREE = [
    "1.2.3.4",
    "Python 3.10.0.1",
    "10.0.0.1.2",
    "v10.0.0.1",
    "1.10.0.0.1",
    "ver=1.0.0.1",
    "http://example.com./",
    "https://8.8.8.8./x",
    "localhosts",
    "mylocalhost",
    "http://[::ffff:8.8.8.8]/",
    "http://127.0.0.1.example.com/",
    "10.0.0.256.",
    "10.0.0.1000",
    "10.0.0.256?",
    "://1.2.3.4",
    "[::ffff:8.8.8.8]",
    "plain words about nothing",
]


class _Scope:
    pass


class _Request:
    url_path = "/probe"
    url_scheme = "https"
    url_full = "https://t/probe"
    method = "POST"
    client_host = "203.0.113.9"

    def __init__(
        self,
        body: bytes = b"",
        content_type: str = "text/plain",
        query: dict[str, str] | None = None,
    ) -> None:
        self._scope = _Scope()
        self._body = body
        self.query_params = query or {}
        self.headers = {
            "user-agent": "x/1",
            "content-type": content_type,
            "content-length": str(len(body)),
        }

    def url_replace_scheme(self, scheme: str) -> str:
        return self.url_full

    async def body(self) -> bytes:
        return self._body

    state = property(lambda self: self._scope)
    scope = property(lambda self: {})


@pytest.fixture(scope="module")
def default_manager() -> Iterator[SusPatternsManager]:
    saved = SusPatternsManager._instance, SusPatternsManager._config
    SusPatternsManager._instance = None
    SusPatternsManager._config = None
    yield SusPatternsManager(SecurityConfig())
    SusPatternsManager._instance, SusPatternsManager._config = saved


def _is_flagged(result: DetectionResult) -> bool:
    return result.is_threat or result.body_read_error is not None


async def _letters(manager: SusPatternsManager, text: str) -> str:
    letters = []
    for context in CONTEXTS:
        result = await manager.detect(
            content=text, ip_address="203.0.113.9", context=context
        )
        letters.append("T" if result["is_threat"] else "-")
    return "".join(letters)


def test_the_floor_rows_are_v440s_five_rows_with_its_flags() -> None:
    assert [row.pattern for row, _numeric in floor.FLOOR_ROWS] == list(V440_ROWS)
    # The file-scheme row is the import table's object (IGNORECASE, no anchors); the
    # rest are compiled with v4.4.0's IGNORECASE | MULTILINE.
    both = re.IGNORECASE | re.MULTILINE
    flags = [row.flags & both for row, _ in floor.FLOOR_ROWS]
    assert flags == [both, both, re.IGNORECASE, both, both]
    assert [numeric for _row, numeric in floor.FLOOR_ROWS] == [
        False,
        True,
        False,
        False,
        False,
    ]


@pytest.mark.parametrize("text", FLOOR_ONLY)
async def test_what_v440_flagged_and_the_host_check_does_not_read_stays_flagged(
    default_manager: SusPatternsManager, text: str
) -> None:
    assert await _letters(default_manager, text) == "TTTT"


@pytest.mark.parametrize("text", CLEAN_ON_EVERY_TREE)
async def test_the_floor_flags_nothing_v440_left_clean(
    default_manager: SusPatternsManager, text: str
) -> None:
    assert await _letters(default_manager, text) == "----"


def test_a_public_legacy_numeric_host_is_not_a_floor_match() -> None:
    numeric = floor.FLOOR_ROWS[1]
    assert list(floor.floor_matches(numeric, "x://8.8.8.8/")) == []
    assert list(floor.floor_matches(numeric, "x://134744072/")) == []
    assert len(list(floor.floor_matches(numeric, "x://2130706433/"))) == 1


class _CountingFloor:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.views: list[str] = []
        real = floor.floor_matches

        def counting(row: tuple[re.Pattern[str], bool], view: str) -> object:
            self.views.append(view)
            return real(row, view)

        monkeypatch.setattr(views_module, "floor_matches", counting)


async def test_a_flagged_request_skips_the_floor(
    default_manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    counting = _CountingFloor(monkeypatch)
    result = await default_manager.detect(
        "http://127.0.0.1/x", "203.0.113.9", "query_param"
    )
    assert result["is_threat"] is True
    assert counting.views == []


async def test_a_request_the_checks_pass_runs_every_row_on_the_one_text(
    default_manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    counting = _CountingFloor(monkeypatch)
    result = await default_manager.detect("hello world", "203.0.113.9", "query_param")
    assert result["is_threat"] is False
    assert counting.views == ["hello world"] * len(floor.FLOOR_ROWS)


@pytest.mark.parametrize(
    "raw,v440_text",
    [
        ("--10.0.0.256", "10.0.0.256"),
        ("#10.0.0.256 x", "10.0.0.256 x"),
        ("a  b\t\tc", "a b c"),
        (" 10.0.0.256 ", "10.0.0.256"),
        ("/*x*/10.0.0.256", "x 10.0.0.256"),
    ],
)
async def test_the_floor_searches_the_text_v440_built(
    default_manager: SusPatternsManager,
    monkeypatch: pytest.MonkeyPatch,
    raw: str,
    v440_text: str,
) -> None:
    counting = _CountingFloor(monkeypatch)
    await default_manager.detect(raw, "203.0.113.9", "query_param")
    assert set(counting.views) == {v440_text}


async def test_the_floor_never_reads_a_view_this_engine_adds(
    default_manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    counting = _CountingFloor(monkeypatch)
    text = "q # c1\n10.0.0.256\n--"
    await default_manager.detect(text, "203.0.113.9", "request_body")
    state = default_manager._detection_state
    processed, _budget, decoded = await default_manager._preprocess_content(
        text, None, state=state
    )
    dropped = await default_manager._comment_dropped_view(decoded, processed, state)
    unstripped = decoded
    assert dropped not in counting.views
    assert unstripped not in counting.views or unstripped == counting.views[0]
    assert set(counting.views) == {counting.views[0]}


async def test_a_category_filter_without_ssrf_skips_the_floor(
    default_manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    counting = _CountingFloor(monkeypatch)
    result = await default_manager.detect(
        "10.0.0.256",
        "203.0.113.9",
        "header",
        enabled_categories={"sqli"},
    )
    assert result["is_threat"] is False
    assert counting.views == []


async def test_the_unit_pass_of_whole_value_rows_runs_the_row_anchored_to_a_value_only(
    default_manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    ran: list[str] = []
    real = floor.floor_matches

    def counting(row: tuple[re.Pattern[str], bool], view: str) -> object:
        ran.append(row[0].pattern)
        return real(row, view)

    monkeypatch.setattr(views_module, "floor_matches", counting)
    token = _whole_value_rows_only.set(True)
    try:
        threats, _matched = default_manager._ssrf_floor_threats(
            ["file://x 10.0.0.256"], "request_body", None
        )
    finally:
        _whole_value_rows_only.reset(token)
    assert ran == [V440_ROWS[0]]
    assert [t["pattern"] for t in threats] == [V440_ROWS[0]]


async def test_an_exhausted_scan_budget_runs_no_floor_search(
    default_manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    counting = _CountingFloor(monkeypatch)
    monkeypatch.setattr(views_module, "_scan_time_budget_exhausted", lambda: True)
    threats, matched = default_manager._ssrf_floor_threats(
        ["10.0.0.256"], "query_param", None
    )
    assert (threats, matched, counting.views) == ([], [], [])


V440_EVENT = {
    "action_taken": "threat_detected",
    "category": "ssrf",
    "context": "query_param",
    "correlation_id": "cid-1",
    "detection_method": "enhanced",
    "event_type": "pattern_detected",
    "ip_address": "203.0.113.9",
    "reason": "Threat detected in query_param",
    "regex_threats": 1,
    "semantic_threats": 0,
    "threat_categories": ["ssrf"],
    "threat_score": 1.0,
    "threats": 1,
    "timeouts": 0,
}


async def test_the_event_of_a_floor_only_request_is_v440s_event(
    default_manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Recorded on v4.4.0 for the same request (WP861 logs, event.py): same category,
    pattern id, context, counts and score."""
    sent: dict[str, object] = {}

    async def capture(**fields: object) -> None:
        fields.pop("consumer_fields", None)
        sent.update(fields)

    monkeypatch.setattr(default_manager, "_send_pattern_event", capture)
    result = await default_manager.detect(
        "10.0.0.256", "203.0.113.9", "query_param", correlation_id="cid-1"
    )
    for key, value in V440_EVENT.items():
        assert sent[key] == value, key
    assert sent["pattern"] == sent["pattern_matched"] == V440_ROW_1
    assert sent["content_preview"] == "10.0.0.256"
    threat = result["threats"][0]
    assert {
        k: threat[k] for k in ("type", "pattern", "match", "position", "category")
    } == {
        "type": "regex",
        "pattern": V440_ROW_1,
        "match": "10.0.0.256",
        "position": 0,
        "category": "ssrf",
    }
    assert threat["weight"] == 1.0
    assert result["threat_score"] == 1.0
    assert (result["original_length"], result["processed_length"]) == (10, 10)


def _floor_bodies(size: int) -> dict[str, str]:
    """Bodies built against each floor row's structure: a long run of the prefix that
    never completes it."""
    return {
        "row1_prefix": " 10.0.0" * (size // 7),
        "row1_userinfo": "://" + "a" * size,
        "row1_slashes": "/" * size,
        "row2_prefix": "://0x" * (size // 5),
        "row2_digits": "://" + "1" * size,
        "row2_at": "://a@" * (size // 5),
        "row3_scheme": "file://" + "a" * size,
        "row3_repeat": "gopher://" * (size // 9),
        "row4_at": "://" + "a@" * (size // 2),
        "row4_one": "://a@" + "b" * size,
        "row5_prefix": "://metadata:" * (size // 12),
        "row5_digits": "://metadata:" + "1" * size,
    }


def _search_seconds(text: str) -> float:
    best = float("inf")
    for _ in range(3):
        start = time.process_time()
        for row in floor.FLOOR_ROWS:
            tuple(floor.floor_matches(row, text))
        best = min(best, time.process_time() - start)
    return best


@pytest.mark.redos_timing
@pytest.mark.parametrize("name", sorted(_floor_bodies(100)))
def test_the_floor_rows_grow_at_most_linearly(name: str) -> None:
    small = _search_seconds(_floor_bodies(25_000)[name])
    large = _search_seconds(_floor_bodies(100_000)[name])
    assert large <= 8 * max(small, 0.0005), (name, small, large)


class TestPipelineEdges:
    """The pipeline's own caps. v4.4.0 recorded in WP861 logs (edges.py): a payload
    whose last byte is the cap is flagged, one byte past the body cap passes
    (`-T-`), and an SSRF value after the 512th JSON value passes."""

    async def _flagged(self, body: bytes, content_type: str = "text/plain") -> bool:
        config = SecurityConfig(enable_redis=False)
        return _is_flagged(
            await detect_penetration_attempt(_Request(body, content_type), config)
        )

    @staticmethod
    def _ending_at(total: int, payload: str = " 10.0.0.256 ") -> bytes:
        padding = "a " * total
        return (padding[: total - len(payload)] + payload).encode()

    @pytest.mark.parametrize("offset", [-1, 0])
    async def test_a_payload_inside_the_body_cap_is_flagged(self, offset: int) -> None:
        cap = SecurityConfig(enable_redis=False).detection_max_body_inspect_bytes
        assert await self._flagged(self._ending_at(cap + offset))

    @pytest.mark.parametrize("offset", [1, 2])
    async def test_a_payload_past_the_body_cap_is_refused_not_passed(
        self, offset: int
    ) -> None:
        cap = SecurityConfig(enable_redis=False).detection_max_body_inspect_bytes
        config = SecurityConfig(enable_redis=False)
        result = await detect_penetration_attempt(
            _Request(self._ending_at(cap + offset)), config
        )
        assert result.body_read_error is not None

    async def test_the_263000_byte_url_body_is_refused_through_body_read_error(
        self,
    ) -> None:
        unit = b"url=http://169.254.169.254/latest "
        body = (unit * (263000 // len(unit) + 1))[:263000]
        config = SecurityConfig(enable_redis=False)
        result = await detect_penetration_attempt(_Request(body), config)
        assert result.is_threat is False
        assert result.body_read_error is not None

    @pytest.mark.parametrize("cap", [10_000, 65_536])
    @pytest.mark.parametrize("offset", [-1, 0, 1])
    async def test_a_payload_at_a_content_cap_is_flagged(
        self, cap: int, offset: int
    ) -> None:
        assert await self._flagged(self._ending_at(cap + offset))

    @pytest.mark.parametrize("payload", ["http://169.254.169.254/latest", "10.0.0.256"])
    @pytest.mark.parametrize("values", [4, 599, 1999])
    async def test_a_payload_in_a_late_json_value_is_flagged(
        self, payload: str, values: int
    ) -> None:
        items = {f"k{i}": "x" for i in range(values)}
        body = json.dumps({**items, "last": payload}).encode()
        assert await self._flagged(body, "application/json")


@pytest.mark.parametrize("digits", [4000, 4300, 4301, 25_000])
async def test_a_decimal_run_past_the_int_digit_limit_is_clean_not_an_error(
    digits: int,
) -> None:
    """v4.4.0 raised ValueError out of the scan from 4301 digits (int() limit)."""
    config = SecurityConfig(enable_redis=False)
    body = ("://" + "1" * digits).encode()
    result = await detect_penetration_attempt(_Request(body), config)
    assert not _is_flagged(result)


# Round 4 (6.1259): for a request the floor alone flags, the threats list equals
# v4.4.0's (category and matched text, critic-r3 ev rows), and so does the
# processed_length unless the text carries a comment marker. The three marker texts
# keep their "--" or "/*x*/" in the processed text on f5e81ca9 as well, so that
# difference is not the floor's and is handed back, not pinned as equal.
V440_FLOOR_ONLY_EVENTS: dict[str, tuple[int, str]] = {
    "--10.0.0.256": (10, "10.0.0.256"),
    "/*x*/10.0.0.256": (12, " 10.0.0.256"),
    "10.0.0.256 ": (10, "10.0.0.256"),
    "10.0.0.256 10.0.0.257 10.0.0.258": (32, "10.0.0.256 "),
    "10.0.0.256 SGVsbG8gMTAuMC4wLjI1NiAgIA==": (27, "10.0.0.256 "),
    "10.0.0.256%20": (10, "10.0.0.256"),
    "172.20.0.300/": (13, "172.20.0.300/"),
    "SGVsbG8gMTAuMC4wLjI1NiAgIA==": (16, " 10.0.0.256"),
    "a --10.0.0.256 b": (14, " 10.0.0.256 "),
    "a%2010.0.0.256%20b": (14, " 10.0.0.256 "),
    "%31%30.0.0.256 ": (10, "10.0.0.256"),
    "http://192.168.0.999/x": (22, "/192.168.0.999/"),
    "x 172.16.0.256": (14, " 172.16.0.256"),
}
COMMENT_MARKER_TEXTS = frozenset(
    {"--10.0.0.256", "/*x*/10.0.0.256", "a --10.0.0.256 b"}
)


@pytest.mark.parametrize("context", CONTEXTS)
@pytest.mark.parametrize("text,recorded", sorted(V440_FLOOR_ONLY_EVENTS.items()))
async def test_a_floor_only_request_reports_v440s_event(
    default_manager: SusPatternsManager,
    monkeypatch: pytest.MonkeyPatch,
    text: str,
    recorded: tuple[int, str],
    context: str,
) -> None:
    monkeypatch.setattr(
        views_module._SusPatternsViewsMixin,
        "_ssrf_floor_threats",
        lambda self, *args, **kwargs: ([], []),
    )
    without_floor = await default_manager.detect(text, "203.0.113.9", context)
    assert not without_floor["is_threat"]
    monkeypatch.undo()
    result = await default_manager.detect(text, "203.0.113.9", context)
    assert [(t["category"], t["match"]) for t in result["threats"]] == [
        ("ssrf", recorded[1])
    ]
    if text not in COMMENT_MARKER_TEXTS:
        assert result["processed_length"] == recorded[0]


# Round 6 (D-358): a regression pin, green on 343faee9 and on the head, no red-first
# run. The threats are 343faee9's (logs/r5/ev2-base-3.10.jsonl) in every context.
D358_SAMPLE = "10.0.0.256 file://x/y http://a@b@c/ ://metadata/"
D358_THREATS = [
    ("file_inclusion", "file://x/y"),
    ("ssrf", "://metadata"),
    ("ssrf", "file://x/y"),
    ("ssrf", "://a@b@"),
    ("ssrf", "://metadata/"),
]


@pytest.mark.parametrize(
    "context", ("header", "query_param", "request_body", "url_path")
)
async def test_the_d358_sample_keeps_343faee9s_threats(
    default_manager: SusPatternsManager, context: str
) -> None:
    result = await default_manager.detect(D358_SAMPLE, "203.0.113.9", context)
    assert result["is_threat"] is True
    assert [(t["category"], t["match"]) for t in result["threats"]] == D358_THREATS


# Round 5 (6.1273): the floor and the import table share one object for the file row.
def test_the_floor_shares_the_import_tables_file_scheme_row() -> None:
    from guard_core import _builtin_import_table as table
    from guard_core.sync.handlers import _suspatterns_ssrf_floor as sync_floor

    source = r"(?:file|dict|gopher|jar|tftp)://[^\s]+"
    table_row = table.IMPORT_COMPILED_TABLE[source]
    async_row = next(p for p, _ in floor.FLOOR_ROWS if p.pattern == source)
    sync_row = next(p for p, _ in sync_floor.FLOOR_ROWS if p.pattern == source)
    assert async_row is table_row
    assert sync_row is table_row
