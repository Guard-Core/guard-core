"""The cost cells of the user-agent plan, shared by the pin and by the script that
measured v4.4.0's opcode counts for them (no guard_core import, so either tree runs it).

Cells: 0, 1, 10 and 50 patterns; headers of 200 and 512 octets in four adversarial
shapes (every literal present and every segment failing; the shortest literal back to
back; latin-1 filler; UTF-8 filler with U+212A and U+0130); and the worst accepted
anchored pattern at its maximum length.
"""

from __future__ import annotations

import gc
import sys
from collections.abc import Callable, Coroutine
from types import FrameType
from typing import TypeAlias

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

ANCHORED_WORST = r"^[a-z]{0,8}-[0-9]{0,8}-x{2,4}$"
ANCHORED_WORST_HEADER = "a" * 8 + "-" + "1" * 8 + "-" + "x" * 4 + "y"


def patterns_of(count: int) -> list[str]:
    return [rf"{n}/[0-9]{{1,3}}\.[0-9]{{1,3}}" for n in NAMES[:count]]


def joiner_patterns_of(form: str, count: int) -> list[str]:
    return [form.replace("{name}", name) for name in NAMES[:count]]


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


def opcode_count(call: Callable[[], Coroutine[object, object, object] | object]) -> int:
    """Python opcodes executed by one steady-state call (of a coroutine that never
    suspends, or of a plain function), with collection run before and held off while
    counting. C work (find, search) is not counted: that half is owed on the landing
    head."""
    counted = 0

    def local(_frame: FrameType, event: str, _arg: object) -> TraceFunction | None:
        nonlocal counted
        counted += event == "opcode"
        return local

    def trace(frame: FrameType, _event: str, _arg: object) -> TraceFunction | None:
        frame.f_trace = local
        frame.f_trace_opcodes = True
        return local

    def run() -> None:
        result = call()
        if isinstance(result, Coroutine):
            try:
                result.send(None)
            except StopIteration:
                return

    run()
    gc.collect()
    gc.disable()
    try:
        sys.settrace(trace)
        run()
        sys.settrace(None)
    finally:
        gc.enable()
    return counted
