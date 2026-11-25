"""The cost cells of the user-agent plan, shared by the pin and by the script that
measured v4.4.0's opcode counts for them (no guard_core import, so either tree runs it).

Cells: 0, 1, 10 and 50 patterns; headers of 200 and 512 octets in four adversarial
shapes (every literal present and every segment failing; the shortest literal back to
back; latin-1 filler; UTF-8 filler with U+212A and U+0130); and the worst accepted
anchored pattern at its maximum length.
"""

from __future__ import annotations

import gc
import re
import sys
from collections.abc import Callable, Coroutine
from types import FrameType, ModuleType
from typing import AnyStr, TypeAlias

TraceFunction: TypeAlias = "Callable[[FrameType, str, object], TraceFunction | None]"

NAMES = [
    "bot", "curl", "wget", "nmap", "nikto", "sqlmap", "zgrab", "spider", "crawl",
    "scrapy", "masscan", "gobuster", "dirbuster", "httpclient", "go-http-client",
    "python-requests", "libwww", "java", "okhttp", "axios", "aiohttp", "httpx",
    "urllib", "mechanize", "phantomjs", "headless", "selenium", "puppeteer",
    "playwright", "wfuzz", "ffuf", "feroxbuster", "nuclei", "whatweb", "wpscan",
    "joomscan", "acunetix", "netsparker", "burp", "zap", "arachni", "skipfish",
    "w3af", "openvas", "nessus", "qualys", "censys", "shodan", "semrush", "ahrefs",
]  # fmt: skip

JOINER_FORMS = [
    "{name}.*zz",
    "{name}.*z{1,3}",
    "{name}.*crawler",
    "{name}/[0-9]{1,3}",
    "{name}[^/]*x",
]  # {name} is one of NAMES
JOINER_COUNTS = (1, 10, 50)

# The adversarial joiner cells: the second literal is present and the first one's
# occurrences are stopped by the joiner's stop character, or the chain fails late.
ADVERSARIAL_FORMS = {
    "dotstar_zz": "{name}.*zz",
    "stop_zz": "{name}[^/]*zz",
    "stop_x": "{name}[^/]*x",
    "dot_z13": "{name}.*z{1,3}",
    "stop_crawler": "{name}[^/]*crawler",
}
ADVERSARIAL_KINDS = [
    "late_fail_stop",
    "late_fail_dot",
    "alt_case",
    "overlap_first",
    "late_second",
]
MINIMAL_ADVERSARIAL = ("bot[^/]*zz", ("zz " + "bot/" * 200)[:512])

ANCHORED_WORST = r"^[a-z]{0,8}-[0-9]{0,8}-x{2,4}$"
ANCHORED_WORST_HEADER = "a" * 8 + "-" + "1" * 8 + "-" + "x" * 4 + "y"


def patterns_of(count: int) -> list[str]:
    return [rf"{n}/[0-9]{{1,3}}\.[0-9]{{1,3}}" for n in NAMES[:count]]


def joiner_patterns_of(form: str, count: int) -> list[str]:
    return [form.replace("{name}", name) for name in NAMES[:count]]


def adversarial_header(kind: str, names: list[str], size: int = 512) -> str:
    def pad(text: str, width: int) -> str:
        return (text + "y" * width)[:width]

    runs = "".join(name + "/" for name in names)
    if kind == "late_fail_stop":
        return pad("zz crawler x " + runs * 200, size)
    if kind == "late_fail_dot":
        return pad("zz crawler x " + "".join(n + " " for n in names) * 200, size)
    if kind == "alt_case":
        text = "zz crawler x " + runs * 200
        return pad("".join(c.upper() if i % 2 else c for i, c in enumerate(text)), size)
    if kind == "overlap_first":
        return pad("zz crawler x " + (min(names, key=len) + "/") * 200, size)
    return pad(runs * 200, size - 14) + "/ zz crawler x"


def adversarial_cells() -> list[tuple[str, int, str, list[str], str]]:
    """(form key, patterns, kind, pattern list, header) of every adversarial cell."""
    out = []
    for form_key, form in ADVERSARIAL_FORMS.items():
        for count in JOINER_COUNTS:
            for kind in ADVERSARIAL_KINDS:
                header = adversarial_header(kind, NAMES[:count])
                out.append(
                    (form_key, count, kind, joiner_patterns_of(form, count), header)
                )
    return out


def _octets(text: str) -> bytes:
    try:
        return text.encode("latin-1")
    except UnicodeEncodeError:
        return text.encode("utf-8", "surrogatepass")


def fill_to(pieces: list[str], size: int) -> str:
    out = ""
    index = 0
    while len(_octets(out)) < size:
        out += pieces[index % len(pieces)]
        index += 1
    while len(_octets(out)) > size:
        out = out[:-1]
    return out


def headers_of(size: int) -> dict[str, str]:
    shortest = min(NAMES, key=len)
    return {
        "every literal failing": fill_to([f"{n}/x " for n in NAMES], size),
        "shortest literal back to back": fill_to([shortest + "/"], size),
        "latin-1 filler": fill_to([f"{n}/xéßÀ " for n in NAMES], size),
        "utf-8 filler": fill_to([f"K{n}/xİ " for n in NAMES], size),
    }


def cells() -> list[tuple[str, list[str], str]]:
    out: list[tuple[str, list[str], str]] = []
    for size in (200, 512):
        for count in (0, 1, 10, 50):
            for shape, header in headers_of(size).items():
                out.append((f"{count}p {size}o {shape}", patterns_of(count), header))
    out.append(("anchored worst at maxlen", [ANCHORED_WORST], ANCHORED_WORST_HEADER))
    return out


def _run_once(call: Callable[[], Coroutine[object, object, object] | object]) -> None:
    result = call()
    if isinstance(result, Coroutine):
        try:
            result.send(None)
        except StopIteration:
            return


def opcode_count(call: Callable[[], Coroutine[object, object, object] | object]) -> int:
    """Python opcodes executed by one steady-state call (of a coroutine that never
    suspends, or of a plain function), with collection run before and held off while
    counting. C work (find, search) is not counted: `chars_handed_to_re` is the
    counter that sees it."""
    counted = 0

    def local(_frame: FrameType, event: str, _arg: object) -> TraceFunction | None:
        nonlocal counted
        counted += event == "opcode"
        return local

    def trace(frame: FrameType, _event: str, _arg: object) -> TraceFunction | None:
        frame.f_trace = local
        frame.f_trace_opcodes = True
        return local

    _run_once(call)
    gc.collect()
    gc.disable()
    try:
        sys.settrace(trace)
        _run_once(call)
        sys.settrace(None)
    finally:
        gc.enable()
    return counted


_SCANNERS = {"search", "match", "fullmatch", "finditer"}


class _CountedPattern:
    def __init__(
        self, compiled: re.Pattern[str] | re.Pattern[bytes], tally: list[int]
    ) -> None:
        self._compiled = compiled
        self._tally = tally

    def __getattr__(self, name: str) -> object:
        method = getattr(self._compiled, name)
        if name not in _SCANNERS:
            return method

        def counted(
            text: str | bytes, pos: int = 0, endpos: int = sys.maxsize
        ) -> object:
            self._tally[0] += max(0, min(len(text), endpos) - pos)
            return method(text, pos, endpos)

        return counted


class _CountingRe:
    def __init__(self, tally: list[int]) -> None:
        self._tally = tally

    def compile(self, pattern: AnyStr, flags: int = 0) -> _CountedPattern:
        return _CountedPattern(re.compile(pattern, flags), self._tally)

    def __getattr__(self, name: str) -> object:
        return getattr(re, name)


def chars_handed_to_re(
    call: Callable[[], Coroutine[object, object, object] | object],
    modules: list[ModuleType],
    forget: Callable[[], None],
) -> int:
    """The characters one steady-state call hands to `re`: the sum of the lengths of
    the strings passed to search, match, fullmatch and finditer (less the position
    they start at, up to the end position). `modules` are the modules whose `re` is
    replaced by a counting twin while the call is warmed up and counted; `forget`
    drops the caches that would hold patterns compiled before the twin was in."""
    tally = [0]
    twin = _CountingRe(tally)
    saved = [(vars(module), vars(module)["re"]) for module in modules]
    for module in modules:
        vars(module)["re"] = twin
    try:
        forget()
        _run_once(call)
        tally[0] = 0
        _run_once(call)
    finally:
        for namespace, original in saved:
            namespace["re"] = original
    return tally[0]
