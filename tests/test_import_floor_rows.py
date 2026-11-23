import json
import os
import subprocess
import sys
from pathlib import Path

import guard_core
from guard_core._builtin_import_rows import IMPORT_COMPILED_ROWS
from guard_core._builtin_import_table import IMPORT_COMPILED_TABLE
from guard_core._ssrf_floor_sources import FLOOR_SOURCES, TABLE_FLOOR_SOURCES
from guard_core.handlers import _suspatterns_ssrf_floor as floor
from guard_core.sync.handlers import _suspatterns_ssrf_floor as sync_floor

REPO_ROOT = Path(guard_core.__file__).resolve().parent.parent
_IMPORT_COMPILE_CEILING = 193 if sys.version_info < (3, 11) else 200

# The table committed at 441ad1fb, the reference for the first-scan cost pin.
_V441AD1FB_ROWS: tuple[str, ...] = (
    "<script[^>]*>[^<]*<\\/script\\s*>",
    (
        "(?:<[A-Za-z/][^<>]*style\\s*=\\s{0,20}[\\\"']?[^<>\\\"']*(?:expression|behavio"
        "r|url)\\s*\\([^)]*\\))"
    ),
    "(?:<object[^>]*>[\\s\\S]*<\\/object\\s*>)",
    "(?:<embed[^>]*>[\\s\\S]*<\\/embed\\s*>)",
    "(?:<applet[^>]*>[\\s\\S]*<\\/applet\\s*>)",
    "(?i)(?:LOAD_FILE\\s*\\([^)]+\\))",
    "\\.\\.;[^/\\\\]*[/\\\\]",
    (
        "\\A\\s*(?:/(?:etc|proc|root|boot)/[^/\\s]|/dev/(?:mem|kmem|port|null|zero|full"
        "|random|urandom|shm|mapper|disk|pts|tty|console|fd|stdin|stdout|stderr|kvm|fus"
        "e|net|loop|sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme|snd|input|dri|watchdog|rtc|tu"
        "n|usb|bus)|/sys/(?:kernel|class|devices|fs|power|module|firmware|bus|block|dev"
        "|hypervisor)(?:/|\\s*\\Z)|/(?:var|usr)/(?:account|cache|crash|games|lib|lib32|"
        "lib64|libexec|lock|log|mail|opt|run|spool|tmp|yp|bin|include|local|sbin|share|"
        "src|www|backups|db|empty|adm)(?:/|\\s*\\Z)|/home/(?:[^/\\s]+/){0,12}\\.[^/.\\s"
        "][^/\\s]*|/(?:opt|srv)/(?:[^/\\s]+/){0,12}(?:\\.[^/.\\s][^/\\s]*|[^/\\s]*\\.\\"
        "w{1,8})(?:/|\\s*\\Z)|(?!c:[/\\\\]fakepath[/\\\\])[a-z]:[/\\\\]\\S|\\\\\\\\[\\w"
        ".$-]+\\\\[\\w.$-]+)"
    ),
    "(?:[;&|]\\s*(?:\\$\\([^)]+\\)|\\$\\{[^}]+\\}))",
    (
        "(?:\\A|[;|&])\\s*(?=[/\\w.\\-])/?(?:[\\w.-]+/)*(?:env\\s+/?(?:[\\w.-]+/)*)?(?:"
        "bash|sh|ksh|csh|tsch|zsh|ash)\\s+-[a-zA-Z]+(?:\\s+(?:'[^']*'|\\\"[^\\\"]*\\\"|"
        "[^\\s;|&]+))?(?=\\s*(?:[;|&]|\\Z))"
    ),
    (
        "\\n[^\\S\\r\\n]*(?:[^=\\s;|&]+=[^\\s;|&]+\\s+)*(?:/?(?:[\\w.-]+/)*env\\s+)?/?("
        "?:[\\w.-]+/)*(?:bash|sh|ksh|csh|tsch|zsh|ash)\\s+-c\\b"
    ),
    "(?i)\\b(?:nc|netcat|ncat)\\s+-[a-z]*e\\b|/dev/tcp/\\d",
    "\\w+(?:['\\\"]+\\w+){1,10}",
    "(?<![A-Za-z0-9_./*?-])[A-Za-z0-9_./*?-]*[?*][A-Za-z0-9_./*?-]*",
    (
        "=(?:https?|ftp):\\/\\/[^\\s'\\\"<>]+\\/[^\\s'\\\"<>\\/]*\\.(?:phtml|php[3-5]?|"
        "phar|jsp|aspx?|pl|py|txt|inc)(?![a-zA-Z0-9])"
    ),
    (
        "\\)\\s*\\(\\s*(?:[&|!]|(?::)?(?:[a-zA-Z][\\w.-]*|\\d+(?:\\.\\d+)*)(?:;[\\w.-]+"
        ")*(?::[\\w.-]+)*\\s*:?[=~<>])"
    ),
    "[a-zA-Z][\\w-]*\\s*=[\\d\\w\\s]*\\*\\)+(?:%00|\\\\u0000|\\\\x00|\\\\0|\\x00)",
    "[a-zA-Z][\\w-]*\\s*=[\\d\\w\\s]*\\*\\)+\\x00",
    "<!(?:ENTITY|DOCTYPE)[^>]+SYSTEM[^>]+>",
    (
        "<!DOCTYPE[^>\\[]+PUBLIC[^>\\[]+[\\\"']https?://(?!(?:www\\.)?w3\\.org/)[^\\\"'"
        ">]+[\\\"'][^>\\[]*>"
    ),
    "(?:<!\\[CDATA\\[.*?\\]\\]>)",
    "<!DOCTYPE[^>\\[]*\\[[\\s\\S]*?<!ENTITY",
    (
        "(?:(?:https?|wss?|ftp):[/\\\\\\t\\r\\n]*|:?\\\\?/\\\\?/|%2f%2f)([^ \\f\\v/\\\\"
        "\\\"'<>\\t\\r\\n][^ \\f\\v/\\\\\\\"'<>]*)|(?:^|[\\s/#])(?=\\d{1,3}(?:\\.\\d{1,"
        "3}){3}|[\\[][0-9a-f.:%]*:|localhost|metadata\\.go)"
    ),
    (
        "(?:https?|wss?|ftp):(?:[/\\\\\\t\\r\\n]|%0[9ad])*([^ \\f\\v/\\\\\\\"'<>\\t\\r"
        "\\n][^ \\f\\v/\\\\\\\"'<>]*)"
    ),
    (
        "(?:\\A|[;,:\\n])\\s*filename\\s*=\\s*[\\\"'](?:[^\\\"']*\\.(?:php\\d*|htaccess"
        "|htpasswd|phtml|shtml|asax|ascx|ashx|asmx|aspx|bash|jspx|phar|phps|asa|asp|bat"
        "|cer|cfc|cfm|cgi|cmd|com|exe|hta|inc|jsp|msi|pht|vbe|vbs|war|wsf|js|pl|py|rb|s"
        "h|ws)|(?:[^\\\"']*[/\\\\])?(?:web\\.config|\\.user\\.ini))(?:[. ]*::\\$DATA)?["
        ". ]*[\\\"']"
    ),
    (
        "(?:\\A|[;,:\\n])\\s*filename\\s*=\\s*[\\\"'][^\\\"']*\\.(?:php\\d*|phtml|shtml"
        "|asax|ascx|ashx|asmx|aspx|bash|jspx|phar|phps|asa|asp|bat|cer|cfc|cfm|cgi|cmd|"
        'exe|hta|jsp|msi|pht|vbe|vbs|war|wsf|js|pl|py|rb|sh|ws)(?![A-Za-z0-9])(?:[^ \\"'
        "'][^\\\"']*)?\\.(?:docx|jpeg|pptx|tiff|webm|webp|xlsx|avi|bmp|doc|gif|ico|jpg|"
        "mkv|mov|mp3|mp4|odt|pdf|png|ppt|svg|tif|wav|xls)(?:[. ]*::\\$DATA)?[. ]*[\\\"'"
        "]"
    ),
    (
        "(?:\\A|[;,:\\n])\\s*filename\\s*=\\s*[\\\"'][^\\\"']*\\.(?:php\\d*|phtml|shtml"
        "|asax|ascx|ashx|asmx|aspx|bash|jspx|phar|phps|asa|asp|bat|cer|cfc|cfm|cgi|cmd|"
        "exe|hta|jsp|msi|pht|vbe|vbs|war|wsf|js|pl|py|rb|sh|ws)(?![A-Za-z0-9])(?:(?:%00"
        "|\\\\u0000|\\\\x00|\\\\0|\\x00|;)[^\\\"']*|\\.)[\\\"']"
    ),
    (
        "(?:\\A|[;,:\\n])\\s*filename\\s*=\\s*[\\\"'][^\\\"']*\\.(?:php\\d*|phtml|shtml"
        "|asax|ascx|ashx|asmx|aspx|bash|jspx|phar|phps|asa|asp|bat|cer|cfc|cfm|cgi|cmd|"
        "exe|hta|jsp|msi|pht|vbe|vbs|war|wsf|js|pl|py|rb|sh|ws)(?![A-Za-z0-9])(?:(?:\\x"
        "00|;)[^\\\"']*|\\.)[\\\"']"
    ),
    (
        "\\A[\\w.\\-]{0,100}\\.(?:php\\d*|phtml|shtml|asax|ascx|ashx|asmx|aspx|bash|jsp"
        "x|phar|phps|asa|asp|bat|cer|cfc|cfm|cgi|cmd|exe|hta|jsp|msi|pht|vbe|vbs|war|ws"
        "f|js|pl|py|rb|sh|ws)(?:\\.(?:docx|jpeg|pptx|tiff|webm|webp|xlsx|avi|bmp|doc|gi"
        "f|ico|jpg|mkv|mov|mp3|mp4|odt|pdf|png|ppt|svg|tif|wav|xls)|;[^/\\\\]{0,60}|\\."
        "|\\s+)\\Z"
    ),
    "\\{\\{\\s*[^\\}]+(?:system|exec|popen|eval|require|include)\\s*\\}\\}",
    "\\{\\%\\s*[^\\%]+(?:system|exec|popen|eval|require|include)\\s*\\%\\}",
    (
        "(?i)<%[=#]?[^%]*(?:system|exec|eval|`|Runtime|IO\\.|File\\.|Dir\\.|\\d+\\s*[-+"
        "*/]\\s*\\d+)[^%]*%>"
    ),
    "\\$\\{[^}]*(?:@[\\w.]+@|\\b\\w+\\s*\\(|\\d+\\s*[*/%+\\-]\\s*\\d+)[^}]*\\}",
    (
        "\\{\\{(?![^\\}]*\\d{4}-\\d{1,2}-\\d{1,2}(?!\\d))(?=[^\\}]*(?:@[\\w.]+@|\\b\\w+"
        "\\(\\s*\\)|['\\\"]?\\d+['\\\"]?\\s*[*/%+\\-]\\s*['\\\"]?\\d+['\\\"]?))[^\\}]*"
        "\\}\\}"
    ),
    (
        "#\\{(?![^\\}]*\\d{4}-\\d{1,2}-\\d{1,2}(?!\\d))(?=[^\\}]*(?:@[\\w.]+@|\\b\\w+\\"
        "s*\\(|['\\\"]?\\d+['\\\"]?\\s*[*/%+\\-]\\s*['\\\"]?\\d+['\\\"]?))[^\\}]*\\}"
    ),
    "(?<![A-Za-z0-9+/])(?-i:gA[SW]V)",
    (
        "(c[A-Za-z_][A-Za-z0-9_]{0,100}(?:\\.[A-Za-z_][A-Za-z0-9_]{0,100}){0,20}\\n[A-Z"
        "a-z_][A-Za-z0-9_]{0,100}\\n)[^ \\t]{0,100}?[Rb]"
    ),
    (
        "'\\s*(?:[\\);]+\\s*)?(?:--|/\\*(?![^*]+\\*/))|'[\\);]*#(?:\\n|\\Z)|'[\\);]*[^"
        "\\S\\n]+#[^\\S\\n]*\\Z"
    ),
    "\\(\\s*[&|]\\s*",
    "(?:file|dict|gopher|jar|tftp)://[^\\s]+",
    "(?i)SELECT\\s+\\*",
)

_COUNT_AT_IMPORT = """
import sys
try:
    import re._compiler as mod
except ImportError:
    import sre_compile as mod
n = 0
orig = mod.compile
def counting(p, flags=0):
    global n
    n += 1
    return orig(p, flags)
mod.compile = counting
import guard_core
import guard_core.handlers.suspatterns_handler
import guard_core.sync.handlers.suspatterns_handler
print(n)
"""

_FIRST_SCANS = """
import asyncio, importlib.util, json, logging, re, sys, warnings
try:
    import re._compiler as mod
except ImportError:
    import sre_compile as mod
warnings.simplefilter("ignore")
logging.disable(logging.CRITICAL)
spec = importlib.util.spec_from_file_location("gen", sys.argv[1])
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)
from guard_core._builtin_import_table import (
    BUILTIN_PATTERN_COMPILE_FLAGS,
    IMPORT_COMPILED_TABLE,
)
from guard_core.handlers._suspatterns_lazy_rows import COMPILED_BUILTIN_PATTERNS
from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt

reference = json.loads(sys.argv[2])
head_table = dict(IMPORT_COMPILED_TABLE)
reference_table = {s: re.compile(s, BUILTIN_PATTERN_COMPILE_FLAGS) for s in reference}
n = 0
orig = mod.compile
def counting(p, flags=0):
    global n
    n += 1
    return orig(p, flags)
mod.compile = counting
config = SecurityConfig(enable_redis=False)

async def run(table, texts):
    counts = []
    for text in texts:
        COMPILED_BUILTIN_PATTERNS.clear()
        COMPILED_BUILTIN_PATTERNS.update(table)
        re.purge()
        before = n
        await detect_penetration_attempt(gen._Request(text), config)
        counts.append(n - before)
    return counts

texts = gen._benign_texts() + gen._fixture_texts()
table = reference_table if sys.argv[3] == "reference" else head_table
print(json.dumps(asyncio.run(run(table, texts))))
"""


def _python(code: str, *arguments: str) -> str:
    env = dict(os.environ)
    env["PYTHONPATH"] = f"{REPO_ROOT}{os.pathsep}{env.get('PYTHONPATH', '')}"
    result = subprocess.run(
        [sys.executable, "-W", "ignore", "-c", code, *arguments],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
        check=True,
    )
    return result.stdout.strip()


def test_every_floor_source_the_floor_reads_from_the_table_is_a_table_key() -> None:
    shared = [source for source, _numeric, shared in FLOOR_SOURCES if shared]
    own = [source for source, _numeric, shared in FLOOR_SOURCES if not shared]

    assert shared
    assert tuple(shared) == TABLE_FLOOR_SOURCES
    assert all(source in IMPORT_COMPILED_TABLE for source in shared)
    assert not any(source in IMPORT_COMPILED_TABLE for source in own)
    assert IMPORT_COMPILED_ROWS[: len(shared)] == TABLE_FLOOR_SOURCES
    for module in (floor, sync_floor):
        for (pattern, _numeric), (source, _n, is_shared) in zip(
            module.FLOOR_ROWS, FLOOR_SOURCES, strict=True
        ):
            assert pattern.pattern == source
            assert (pattern is IMPORT_COMPILED_TABLE.get(source)) == is_shared


def test_importing_guard_core_and_both_handlers_compiles_no_more_than_441ad1fb() -> (
    None
):
    counts = {int(_python(_COUNT_AT_IMPORT)) for _ in range(2)}

    assert max(counts) <= _IMPORT_COMPILE_CEILING


def test_the_first_scan_of_each_generator_text_compiles_no_more_than_441ad1fb() -> None:
    script = REPO_ROOT / "scripts" / "generate_import_rows.py"
    rows = json.dumps(_V441AD1FB_ROWS)
    head, reference = (
        json.loads(_python(_FIRST_SCANS, str(script), rows, arm))
        for arm in ("head", "reference")
    )

    assert len(head) == len(reference) > 100
    assert sum(head) <= sum(reference)
    assert [
        i for i, (h, r) in enumerate(zip(head, reference, strict=True)) if h > r
    ] == []


def test_the_generator_reads_a_table_without_the_floors_file_row() -> None:
    code = (
        "import runpy, sys\n"
        "import guard_core._builtin_import_table as t\n"
        "import guard_core._builtin_import_rows as r\n"
        "from guard_core._ssrf_floor_sources import TABLE_FLOOR_SOURCES as keep\n"
        "for source in keep:\n"
        "    del t.IMPORT_COMPILED_TABLE[source]\n"
        "r.IMPORT_COMPILED_ROWS = tuple(\n"
        "    row for row in r.IMPORT_COMPILED_ROWS if row not in keep\n"
        ")\n"
        "sys.argv = ['generate_import_rows.py', '--check']\n"
        f"runpy.run_path({str(REPO_ROOT / 'scripts' / 'generate_import_rows.py')!r}, "
        "run_name='__main__')\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = f"{REPO_ROOT}{os.pathsep}{env.get('PYTHONPATH', '')}"

    result = subprocess.run(
        [sys.executable, "-W", "ignore", "-c", code],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )

    assert result.returncode == 1, result.stdout + result.stderr
    assert "stale" in result.stdout
