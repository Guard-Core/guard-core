---

title: Detection Tuning
description: Guide to tuning guard-core's detection engine for optimal sensitivity vs performance tradeoffs
keywords: detection tuning, sensitivity, performance, false positives, guard-core
---

Detection Tuning
================

The detection engine's behavior is controlled by several `SecurityConfig` fields prefixed with `detection_`. This guide explains each field and how to tune them for different deployment scenarios.

Configuration Fields
--------------------

### `detection_compiler_timeout`

**Type**: `float` | **Default**: `2.0` | **Range**: 0.1 - 10.0

Maximum time in seconds for a single regex pattern match, judged by the CPU the pattern itself used (a custom pattern by its worker's CPU when the worker finishes, a built-in pattern by the scan's own CPU), so time spent waiting for the GIL or a free worker is not counted. The six windowed built-in rows run on the request thread like every other built-in row, and a started custom scan that has not finished is cut only at `detection_max_scan_seconds` of wall time, so a worker starved of the GIL by busy request threads is slow, not expensive. Patterns that use their budget are cancelled, preventing ReDoS attacks from consuming server resources. Waiting for a free worker is not part of the budget but is bounded by the same value: a scan that gets no worker in that time never ran, so the request answers `503` with `Retry-After` set to this value in whole seconds (rounded up), a `suspicious_request` event and a log line that names the wait and the surface (url path, query, header or body field), and no strike, under `fail_secure=True`; under `fail_secure=False` or passive mode it passes with the event. Such an expiry still counts toward replacing a pool held by stuck workers.

| Value    | Tradeoff                                                     |
|----------|--------------------------------------------------------------|
| `0.5`    | Very aggressive. May cause false negatives on complex inputs.|
| `2.0`    | Balanced. Catches most attacks while limiting resource usage.|
| `5.0`    | Permissive. Better detection but higher latency risk.        |

### `detection_max_scan_seconds`

**Type**: `float` | **Default**: `10.0` | **Range**: 0.1 - 60.0

CPU time allowed for regex scanning one request (thread CPU time, not wall time, so a busy or CPU-starved host does not exhaust it), summed across every field (query parameters, headers, body values) and every pattern, not per `detect()` call. Once the budget is spent, the remaining patterns and request values are not scanned and the request gets a weighted `pattern_timeout` threat (pattern `scan_time_budget_exhausted`) that counts toward the anomaly score and the reported `timeouts`, the same way a per-pattern `detection_compiler_timeout` does, so padding a request with filler cannot silently skip detection. The default is far above normal traffic (a few milliseconds per request, roughly 16 ms for 8,863 characters on one measured CPU) and about 6 times the worst legitimate case the value cap allows (256 benign query parameters, 512 scan units, measured at about 1.5 s on that CPU), which leaves headroom for slower hosts. Only regex pattern CPU time counts, not decoding or semantic analysis. A pattern that hits `detection_compiler_timeout` is charged that timeout.

In the async tree the scan awaits the regex worker instead of blocking the event loop, so other requests run between patterns. A single regex that is already executing still holds the GIL until it returns. The sync tree has no event loop and keeps blocking.

### `detection_pattern_validation_cache_path`

**Type**: `str | None` | **Default**: `None`

Optional file path for a disk-backed pattern-validation cache. When set, the empirical cost-verdict outcome of `validate_pattern_safety` (probe synthesis plus timed subprocess probes) is cached keyed by pattern, flags, the effective content-length cap, interpreter, validator source, and engine version, so a process boot reuses prior certifications instead of re-timing every custom pattern. The cheap deterministic layers (dangerous constructs, compile check, structural detectors) always re-run; entries from a different engine version, interpreter or validator sources are ignored and overwritten, host-caused rejects (deadline, subprocess timeout) are never stored, and a cache file or directory that is group- or world-writable or owned by another user is not loaded or written (every pattern is then validated in full). Leave unset to keep every validation fully empirical. Aimed at shared-nothing workers and hosts where subprocess spawn latency makes startup validation prohibitively slow.

### `detection_max_content_length`

**Type**: `int` | **Default**: `10000` | **Range**: 1000 - 100000

Maximum character count for content passed to the detection engine. Content exceeding this limit is truncated (with attack-preserving logic if enabled).

| Value     | Tradeoff                                                    |
|-----------|-------------------------------------------------------------|
| `3000`    | Fast processing. May miss attacks in large request bodies.  |
| `10000`   | Balanced for most APIs.                                     |
| `50000`   | Thorough scanning. Higher memory and CPU usage per request. |

### `detection_max_body_inspect_bytes`

**Type**: `int` | **Default**: `262144` | **Range**: 1024 - 10485760

Maximum bytes read from the start of the request body and inspected during detection. A body up to this cap is scanned in full.

A body past the cap is never passed unscanned. The prefix is scanned (through the adapter's `BoundedBodyReader.read_body_prefix`, or, when the adapter has none, the body is left unread), and a clean prefix is answered with the body-read failure outcome: `400` under `fail_secure`, a `suspicious_request` event and no strike. With `fail_secure=False` the request passes on the prefix scan alone, with the event. A threat inside the prefix is reported as a threat. The cap is a memory bound: raise it to scan larger bodies in full, at the cost of holding more memory per inspected request.

A route whose `max_request_size` is above this cap uses that value as its own inspect cap, so a route that accepts large bodies has them scanned in full while a sibling route without it is refused past the global cap. The route's `max_request_size` then also sets how much of a body one request holds in memory for scanning. v4.4.0 used `max_request_size` only for the 413 gate, so this is a change for a route that sets it: measured, inspecting up to it costs about 0.7 to 0.85 CPU seconds per MB of text and, on the async tree, an event-loop stall of about 0.18 s per MB of clean body (0.37 s at 2 MB, 0.71 to 0.74 s at 4 MB).

Distinct from `detection_max_content_length` (the regex scan window over already-decoded content) and `max_request_size` (the request-size gate that returns a 413).

A request whose `Content-Type` is `multipart/form-data` (the media type before any `;`, case-insensitive) uses `detection_max_file_inspect_bytes` instead of this cap, so this field is not the memory bound for uploads. The full-body scan window and the pattern validation cap follow the larger of the two limits, so lowering only this field does not lower what a multipart request holds or scans.

### `detection_max_file_inspect_bytes`

**Type**: `int` | **Default**: `1048576` (1 MiB) | **Range**: 1024 - 10485760

The inspect limit for a request whose `Content-Type` is `multipart/form-data`, which is where file uploads arrive. Every other body keeps `detection_max_body_inspect_bytes`. A multipart body up to this limit is scanned in full.

A multipart body past the limit is refused: the prefix is scanned, a threat inside it is reported as a threat, and a clean prefix is answered with the body-read failure outcome, `400` under `fail_secure`, a `suspicious_request` event and no strike. With `fail_secure=False` the request passes on the prefix scan alone, with the event. It is never a silent prefix pass.

Raise it to accept larger uploads, at the cost of holding more memory per inspected upload and spending more CPU time pattern-matching it. A route whose `max_request_size` is above the applicable limit uses that value as its own inspect limit, for both kinds of body. For one upload route that takes files up to 5 MB, `@guard_deco.max_request_size(5 * 1024 * 1024)` scans the whole file there while every other route keeps the global limits; for every upload, `SecurityConfig(detection_max_file_inspect_bytes=5_000_000)`. `max_request_size` was only the 413 gate in v4.4.0; above the applicable limit it now also sets how many bytes are inspected, at about 0.7 to 0.85 CPU seconds per MB of text and, on the async tree, an event-loop stall of about 0.18 s per MB of clean body (0.37 s at 2 MB, 0.71 to 0.74 s at 4 MB).

A multipart upload past the default (1 MiB) on a route without a larger `max_request_size` is answered `400` under `fail_secure`, with a `suspicious_request` event and no strike. The warning in the log and the event detail name the field to raise (`detection_max_file_inspect_bytes` for multipart, `detection_max_body_inspect_bytes` for other bodies) and the per-route `max_request_size`.

What the default costs on guard-core 5.0.0 (Python 3.11, arm64), with 1 MiB uploads and 64 read slots busy on every request at once, per adapter and per body. The CPU and the RSS come from 64 requests in flight and the heap from one request alone (`tracemalloc`). The adapters are fastapi-guard, flaskapi-guard and djapi-guard. The figures in brackets are v4.4.0 with the adapters of its release and the same bytes scanned (v4.4.0 has no file limit, so its body limit is raised to 1 MiB), measured by `perf_gate/multipart_cells.py` on the same host:

| Reader | Body (1 MiB) | CPU seconds per MB | Heap of one request (v4.4.0) | Peak RSS, 64 in flight, two runs (v4.4.0) | Answered 200 of 64 |
|--------|--------------|--------------------|------------------------------|-------------------------------------------|--------------------|
| fastapi | text | 0.72 | 7.5 MB (131.3 MB) | 494 to 721 MB (5,905 MB) | 64 |
| flask | text | 0.75 | 8.4 MB (2.4 MB) | 484 to 508 MB (80 MB) | 64 |
| django | text | 0.80 | 9.5 MB (132.3 MB) | 619 to 864 MB (5,346 MB) | 64 |
| fastapi | percent-encoded text | 0.67 | 8.5 MB (149.0 MB) | 518 to 717 MB (6,763 MB) | 64 |
| flask | percent-encoded text | 0.69 | 9.4 MB (2.4 MB) | 482 to 524 MB (81 MB) | 64 |
| django | percent-encoded text | 0.76 | 10.5 MB (150.1 MB) | 728 to 872 MB (6,956 MB) | 64 |
| fastapi | binary | 0.11 | 11.9 MB (20.6 MB) | 396 to 396 MB (466 MB) | 64 |
| flask | binary | 0.11 | 12.8 MB (2.4 MB) | 406 to 466 MB (76 MB) | 64 |
| django | binary | 0.11 | 10.0 MB (21.7 MB) | 282 to 284 MB (529 to 573 MB) | 64 |

Every upload of every cell was answered `200`, in two runs of each cell. The peak RSS of 64 requests in flight moves between runs (the two runs of one cell are given), and the heap of one request is the same in both. v4.4.0 held 131 to 150 MB of heap per request and 5.3 to 7.0 GB of RSS for a text body on the async reader and on Django, which is where the engine now stays at 7.5 to 10.5 MB and below 1 GB. The Flask figures of v4.4.0 are not a floor: its Flask path scanned much less of a multipart body, so they measure much less work. Reproduce one cell from a checkout of the adapter with `PYTHONPATH=<adapter checkout>:<guard-core checkout> python -m perf_gate.multipart_cells cell <reader> <mp-flat|mp-escaped|mp-binary> 1048576 64`, and the heap of one request with `cell <reader> <shape> 1048576 1 --tm`, from a checkout of guard-core 5.0.0.

The async tree has no read-slot cap by default (`async_body_read_max_concurrent` is `None`), so its memory is the per-request figure times the uploads in flight.

The full-body scan window and the pattern validation cap follow the larger of this limit and `detection_max_body_inspect_bytes`, so lowering only the body limit does not lower multipart. I make no claim that typical uploads fit within 1 MiB.

Distinct from `max_request_size` (the request-size gate that returns a 413).

### `body_read_timeout`

**Type**: `float` | **Default**: `3.0` | **Range**: 0.0 (exclusive) - 30.0

Seconds a request-body read may sit idle. Detection reads the body through the adapter's `read_body_prefix_until_idle(max_bytes, idle_timeout)` and passes this value as `idle_timeout`. A client that keeps sending is never cut off, however large the upload. A client that stops sending for this long is: the adapter raises `BodyReadStalledError` and guard-core answers `408` when `fail_secure` is on, or logs it, sends an event and lets the request through when it is off. A read that fails (a dropped connection, an adapter error) answers `400` under `fail_secure`. Neither outcome counts as a strike.

An adapter that has no `read_body_prefix_until_idle` is read through `read_body_prefix`, then `body`, awaited in full with no deadline of its own. One warning per adapter class names the missing method, and the server's own timeout is the only bound on such a read. `guard_core.sync` reads on the request thread and never on another thread, so no read is abandoned half-way; a sync adapter applies the idle timeout to its stream or maps the server's socket timeout to `BodyReadStalledError`.

The same value is how long a read waits for a free slot when a slot limit is set (`async_body_read_max_concurrent`, `sync_body_read_max_concurrent`). The async tree also uses it as the `asyncio.wait_for` bound on the response-body read of a `return_pattern` rule.

### `async_body_read_max_concurrent`

**Type**: `int | None` | **Default**: `None` | **Range**: 1 - 10000 | **Scope**: async tree

`None` means no limit, as in v4.4.0: a request-body read never waits for a slot, so a flood of slow clients is bounded by `body_read_timeout` and the server's own limits only. When set to `N`, the `N+1`th concurrent read waits for a slot for up to `body_read_timeout`, then gets the `fail_secure` outcome: `408` with a log line and an event and no strike when `fail_secure` is on, a log line and an event and the request passes unscanned when it is off, never a silent skip. Size it with care: N slow clients that hold every slot make each other body wait for one. The bound is per process; event loops on several threads share it as a soft limit.

### `sync_body_read_max_concurrent`

**Type**: `int` | **Default**: `64` | **Range**: 1 - 10000 | **Scope**: sync tree

Request bodies the sync tree reads at once, each on its own request thread. A further request waits for a slot for up to `body_read_timeout`, then gets the same `fail_secure` outcome as above. The async tree does not read this field.

### `detection_preserve_attack_patterns`

**Type**: `bool` | **Default**: `True`

When `True`, the truncation algorithm identifies attack-like regions in the content and preserves them in the truncated output, even if they fall beyond the `max_content_length` boundary. Set to `False` for simple left-truncation when performance is critical.

### `detection_semantic_threshold`

**Type**: `float` | **Default**: `0.7` | **Range**: 0.0 - 1.0

Minimum score from the `SemanticAnalyzer` to classify content as a threat. The semantic analyzer scores content across multiple attack types (XSS, SQL injection, command injection, path traversal, template injection).

| Value    | Tradeoff                                                     |
|----------|--------------------------------------------------------------|
| `0.3`    | Very sensitive. High detection rate but more false positives.|
| `0.7`    | Balanced. Good detection with low false positive rate.       |
| `0.9`    | Conservative. Only high-confidence semantic threats trigger. |

!!! note "Separate from the threat score threshold"
    `detection_semantic_threshold` is the knob for semantic findings. `detection_threat_score_threshold` only governs the regex anomaly score and does not silence a semantic finding. A value of `0.0` flags every request and is reported by `fail_on_misconfiguration`.

!!! info "Semantic vs Regex"
    Regex patterns provide definitive threat detection. Semantic analysis is a secondary layer that catches obfuscated or novel attacks. Lowering the semantic threshold increases the chance of catching evasion attempts but also increases false positives on legitimate content containing technical terms.

### `excluded_semantic_detection_headers`

**Type**: `set[str]` | **Default**: `set()`

Opt-in list of header names whose values skip the semantic analyzer only, matched case-insensitively. Regex category scanning of those headers is unchanged, and `excluded_detection_headers` keeps its own meaning (a listed header is not scanned at all). The semantic analyzer counts base64 as obfuscation and encoding layers, so JWT session cookies and bearer tokens can score close to `detection_semantic_threshold` (0.30 to 0.59 measured on sample cookies, 0.71 reported). For apps with JWT sessions, set `excluded_semantic_detection_headers={"cookie", "authorization"}` instead of raising the global threshold. A route can add names with `@security.detection_exclusion(semantic_headers={...})`.

### `detection_anomaly_threshold`

**Type**: `float` | **Default**: `3.0` | **Range**: 1.0 - 10.0

Number of standard deviations slower than the mean execution time to flag a pattern as anomalous; a faster-than-average execution is never flagged. This tracks performance anomalies, not security threats. Anomaly events sent to the agent handler are additionally rate-limited per pattern by `PerformanceMonitor`'s `anomaly_emission_cooldown` (default 60s), so a host-wide stall cannot burst thousands of events at once, see `docs/internals/detection-engine.md`.

| Value    | Tradeoff                                                     |
|----------|--------------------------------------------------------------|
| `2.0`    | Sensitive anomaly detection. More alerts on normal variance. |
| `3.0`    | Standard. Catches significant deviations.                    |
| `5.0`    | Only extreme outliers trigger alerts.                        |

### `detection_slow_pattern_threshold`

**Type**: `float` | **Default**: `0.1` | **Range**: 0.01 - 1.0

Execution time in seconds above which a pattern is considered slow. Slow patterns are reported in performance diagnostics and may indicate ReDoS vulnerability.

### `detection_monitor_history_size`

**Type**: `int` | **Default**: `1000` | **Range**: 100 - 10000

Number of recent performance metrics retained in the `PerformanceMonitor`. Larger values provide better statistical analysis but consume more memory.

### `detection_max_tracked_patterns`

**Type**: `int` | **Default**: `1000` | **Range**: 100 - 5000

Maximum number of unique patterns tracked by the performance monitor. When exceeded, the oldest pattern's stats are evicted. Also controls the `PatternCompiler` cache size.

### `detection_threat_score_threshold`

**Type**: `float` | **Default**: `1.0` | **Range**: 0.0 - 10.0

Regex anomaly score required to flag a request as a threat.

!!! warning "This does not govern semantic findings"
    A request is a threat when its regex anomaly score reaches `detection_threat_score_threshold` **or** the semantic analyzer reports any finding. Raising `detection_threat_score_threshold` therefore does **not** silence semantic findings. Use [`detection_semantic_threshold`](#detection_semantic_threshold) to tune those. A value of `0.0` flags every request and is reported by `fail_on_misconfiguration`.

### `detection_scan_body`

**Type**: `bool` | **Default**: `True`

Whether to scan the request body during detection. Set to `False` to restrict detection to the URL path, query parameters, and headers: the body is then never read or matched, regardless of its shape.

### Source file paths in JSON bodies

A value that is a bare script or source file name (`index.php`, `run.sh`, `q.sql`, `app.rb`) in a query value or a JSON body field is flagged as a sensitive file access. Four JSON shapes that webhooks send list changed files, so Guard Core does not flag a plain path (the value ends at the extension, with no suffix trick, path info or query string) in them:

| Shape | Pinned example |
|---|---|
| Push change list: `added`, `removed`, `modified` of an object reached through `commits` or `head_commit` | `{"commits": [{"modified": ["src/app/main.py"]}]}` |
| Review comment: `path` beside `diff_hunk` or `position` | `{"comment": {"path": "src/app.py", "diff_hunk": "@@ -1 +1 @@", "position": 3}}` |
| Pull request file: `filename` beside `patch` or `status` | `[{"filename": "setup.py", "status": "modified", "patch": "@@ -1 +1 @@"}]` |
| Stack frame: `filename` or `abs_path` beside `lineno` or `function`, inside `frames` | `{"frames": [{"filename": "app/main.py", "abs_path": "/srv/app/app/main.py", "function": "main", "lineno": 9}]}` |

A push change list also clears the rows for sensitive file names, so a push that lists `config/settings.py`, `.env.example`, `config/database.yml`, `wp-config.php` or `tsconfig.json` is not flagged: `{"commits": [{"added": ["config/settings.py", ".env.example"]}]}`. Only a plain relative name is cleared. `../.env`, `/srv/app/.env`, `.env?x=1`, `settings.py/x`, `.env%00.jpg` and `settings.py;.jpg` are still flagged. In a stack frame, `abs_path` also clears the absolute path row.

A scalar such as `{"path": "x.py"}`, `{"file": ".env"}` or `{"page": "index.php"}`, the same names under any other key, a trick suffix (`main.php%00.jpg`) and traversal in these shapes are still flagged.

A body field that carries another benign shape is the route's to declare, with `detection_exclusion(body_fields=...)`. A set skips the field in every category. A map from a field name to a set of categories skips only those categories for that field, and every other category still applies to it (the same two forms and the same validation as `params`):

```python
@security.detection_exclusion(body_fields={"changed_file"})
async def every_category_skipped():
    return {"status": "ok"}


@security.detection_exclusion(body_fields={"changed_file": {"sensitive_file"}})
async def only_sensitive_file_skipped():
    return {"status": "ok"}
```

`SecurityConfig.excluded_detection_body_fields` takes the same two forms for every route, and a route's own value replaces the global one (it is not merged with it):

```python
config = SecurityConfig(
    excluded_detection_body_fields={"changed_file": {"sensitive_file"}},
)
```

A JSON body field is named by its exact path, matched case-insensitively. A bare name is the top-level key only, so `sig` skips `{"sig": ...}` and still scans `{"anything": {"sig": ...}}`. A dotted path names a nested field, `proofs[]` crosses every element of an array, and a key that holds a dot or a bracket is written in brackets. An excluded object or array skips everything under it. The map form takes the same paths:

```python
config = SecurityConfig(
    excluded_detection_body_fields={
        "proof.sig",  # {"proof": {"sig": ...}} only
        "proofs[].sig",  # {"proofs": [{"sig": ...}, {"sig": ...}]}
        '["a.b"]',  # the top-level key "a.b", not {"a": {"b": ...}}
    },
)
config = SecurityConfig(
    excluded_detection_body_fields={"items[].note": {"sensitive_file"}},
)
```

An `application/x-www-form-urlencoded` or multipart text-part field is matched by its name as the framework hands it over, so `proof[sig]` is one name and is excluded by `proof[sig]`. A JSON document inside a string value, and a subtree below `detection_max_json_depth`, are scanned in full, whatever the paths name. A body-field exclusion, or a per-field category skip, no longer applies to JSON that arrives in a query parameter or a header; on the base it leaked into those carriers, so operators who relied on that see new detections there.

A body sent under a content type that is not JSON, form or multipart is scanned as one text, as before. When it starts with `{` or `[`, each of its string literals that holds a backslash is also decoded and scanned on its own, so an escaped payload (`\u003cscript\u003e`, also nested in further escaped JSON) is found; a body with no backslash is not walked. Path rows which need a whole value never apply to those literals.

### Opaque signed or encoded fields

A field that holds a signature, a token or another opaque encoded value (base64, base64url, hex, a JWT) is random text to the scanner. The built-in rows no longer flag a panel word or a pickle module name that such a value happens to spell: `myvpn`, `RDWeb` and the other panel words need no letter, digit or plus sign on their left (a hyphen, an underscore, a dot and every punctuation mark still count as a boundary) and no letter or digit on their right, and a bare `cposix`, `csubprocess` or `c__builtin__` is not flagged only when both hold: its left neighbour, in every view the engine scans (the text as written, the decoded text and the normalised text), is a letter, a digit or `+`, or is one of `/ _ . -` with a letter or digit on its right; and no whitespace follows it, at the end of the value included, because any whitespace after the name flags it, as the newline that ends every pickle's global opcode does. Every other neighbour is flagged as at v4.4.0 (`x/cposix/` and `x&#65;cposix` included). A fullwidth or zero-width neighbour counts as the letter it normalises to, or as nothing, so a name beside one is lost in the cases above. The name is also read in the text as written, which adds detections: where v4.4.0's processed view base64-decoded the whole value and lost the name, the raw text still holds it, so `bz-cposix_ac`, `x.bDz-cposix_ac` and `cposixlpbAo590cmKAY6TS8xIS` are flagged and were not at v4.4.0 (about 1 in 6000 values shaped like the first in the reviewers' measurement, none of 10000 random substitutions; for random base64 data a given 6-character name at a given position is about 64^-6, arithmetic and not measured).

A value that is one opaque token is read more closely. A token is one base64url run (letters, digits, `-` and `_`), or several of them joined by `.` (a JWS, JWT or JWE) or `~` (the disclosures of an SD-JWT), with at least one run of 22 characters or more, and a longest segment that holds both an uppercase and a lowercase letter. In a token `-` and `_` are letters of the alphabet, not boundaries, so a panel word or a pickle module name that one of them touches (`...Qk1a-myvpn_Rz9x...`, a signature that happens to spell it) is not flagged. A `.` or a `~` still bounds a word, with the pickle loss set above applying to it (inside a token `~cposixY` is flagged, `.cposix` at the end of a segment or before a `.` is flagged, and `.cposixY` is not, because a `.` on the left and a letter on the right is in that set), and a DNS host name however long its labels (`sslvpn.corp.example.com`, `sslvpn-gateway-production-eu.example.com`, an IDN name ending `.xn--p1ai`, a name with a trailing dot) or a single-case dashed value (`my-global-protect-gw`, `sslvpn-gateway-production-eu`) is not a token and keeps its verdict. Nothing else changes: the decoded views of the value are scanned as before, so a base64url-encoded probe or attack is flagged, and a JWT whose decoded claims hold a panel word is flagged. The rule reads a value scanned as a whole (a query value, a JSON body field, a form or multipart field, a header); a token inside a larger text keeps the neighbour rule, which covers a JSON text carried in a query value, in a string or as a `text/plain` body, and the URL path. The one case the rule gives up is an app that splits a value on `-` or `_` to build a path from it, and the loss is a class, not a shape: any human-readable identifier of 22 or more characters of the token grammar with at least one uppercase letter (Title_Snake and Title-Kebab names, a single capital, digits included, and a host name whose label holds an underscore and a capital) is read as a token, so a panel word that `-` or `_` borders in it is not flagged (`Sslvpn-Gateway-Production-EU`, `Sslvpn_gateway_production_eu`, `How_to_configure_myvpn_client`, `How-To-Configure-MyVPN-Client`, `Deploy_SSLVPN_Gateway_Production`; the same name in lowercase, `how_to_configure_myvpn_client`, is flagged). A better discriminator is tracked separately. Two leftovers keep the neighbour rule, a false positive and never a loss: a JWT whose segments are valid host labels and whose last segment is letters only (about 1 in 7700 HS256 signatures, never an RS256 one), and a token whose longest segment happens to be single-case (about 2 in 100000).

What no rule can tell apart is a word between two of the characters a path is made of inside an opaque value that is not such a token (a slash or an equals sign in base64, a dot in a JWT, a short run of base64url): `.../myvpn/...` in a signature reads as a path. An app that has such a field closes it for that field and no other, and each carrier of a value has its own exclusion:

| Carrier | Global (`SecurityConfig`) | Per route (`detection_exclusion`) |
|---|---|---|
| JSON body field | `excluded_detection_body_fields` | `body_fields=` |
| Query parameter | `excluded_detection_params` | `params=` |
| Request header | `excluded_detection_headers` | `headers=` |

An excluded value is not scanned at all, so exclude only values the app verifies itself, such as a checked signature or token, never free text. A sibling field that is not excluded is still scanned. Which fields a name reaches in a nested document is described with each exclusion option above.

```python
config = SecurityConfig(excluded_detection_body_fields={"sig"})


@security.detection_exclusion(body_fields={"sig"}, params={"sig"})
async def verify_signed_payload():
    return {"status": "ok"}
```

___

Tuning Profiles
---------------

### High Security

For applications handling sensitive data where false negatives are unacceptable:

```python
SecurityConfig(
    detection_compiler_timeout=5.0,
    detection_max_content_length=50000,
    detection_preserve_attack_patterns=True,
    detection_semantic_threshold=0.3,
    detection_anomaly_threshold=2.0,
    detection_slow_pattern_threshold=0.05,
)
```

### Balanced (Default)

Suitable for most production deployments:

```python
SecurityConfig(
    detection_compiler_timeout=2.0,
    detection_max_content_length=10000,
    detection_preserve_attack_patterns=True,
    detection_semantic_threshold=0.7,
    detection_anomaly_threshold=3.0,
    detection_slow_pattern_threshold=0.1,
)
```

### High Performance

For high-throughput APIs where latency is critical:

```python
SecurityConfig(
    detection_compiler_timeout=0.5,
    detection_max_content_length=3000,
    detection_preserve_attack_patterns=False,
    detection_semantic_threshold=0.9,
    detection_anomaly_threshold=5.0,
    detection_slow_pattern_threshold=0.05,
    detection_monitor_history_size=100,
    detection_max_tracked_patterns=200,
)
```

### Detection Disabled

For routes where detection is not needed (e.g., health checks):

```python
SecurityConfig(
    enable_penetration_detection=False,
)
```

Or per-route via decorators:

```python
@security.suspicious_detection(enabled=False)
async def health_check():
    return {"status": "ok"}
```

___

Diagnostics
-----------

The `SusPatternsManager` provides runtime diagnostics:

```python
from guard_core.handlers.suspatterns_handler import sus_patterns_handler

# None until the app has handled its first request,
# which is when the detection engine is configured
stats = await sus_patterns_handler.get_performance_stats()
# {
#     "summary": {"total_executions": 15432, "avg_execution_time": 0.003, ...},
#     "slow_patterns": [...],
#     "problematic_patterns": [...],
#     "caches": {"compiled_patterns": {...}, "linear_path_patterns": {...}}
# }

caches = await sus_patterns_handler.get_cache_stats()
# {
#     "compiled_patterns": {"hits": 0, "misses": 0, "evictions": 0, "size": 0,
#                           "max_size": 1000, "hit_rate": None},
#     "linear_path_patterns": {...},
#     "pattern_validation": {...},   # only with detection_pattern_validation_cache_path
# }

status = await sus_patterns_handler.get_component_status()
# {"compiler": True, "preprocessor": True, "semantic_analyzer": True, "performance_monitor": True}
```

Use these diagnostics to identify patterns that need optimization or replacement.

`get_cache_stats()` reports the hits, misses, evictions, size, maximum size and hit rate (`hits / (hits + misses)`, `None` before the first lookup) of every cache the detection engine keeps, with counters that start at the first use and survive `clear_cache()`:

- `compiled_patterns` is the `PatternCompiler` cache of compiled regular expressions, bounded by `detection_max_tracked_patterns`. The blocked user-agent patterns (`blocked_user_agents`) and `add_pattern` compile through this cache, so a blocked user-agent pattern is compiled once per pattern set and its hit rate rises with traffic; the built-in rows are compiled when the pattern set is built and are not looked up again. Adding or removing a pattern clears the cache, and the counters survive the clear.
- `linear_path_patterns` is the cache of the linear-time path programs (the rows that walk a path prefix), filled when a path row is first used.
- `pattern_validation` is the disk-backed verdict cache of `detection_pattern_validation_cache_path`, present only when that path is set. Measured with 20 custom patterns added at two boots on one cache file (`PYTHONPATH=. python -m perf_gate.cache_hit_rate` from a guard-core checkout): the hit rate is 0.0 at the first boot (20 misses) and 1.0 at the second (20 hits), so a hit rate near 1.0 on a restart shows the cache is doing its job. The same run reports 20 misses and 20 hits for `compiled_patterns` (hit rate 0.5): each add compiles once for the safety check and reuses that compile for storage.

Binary uploads and the artifact density gate
--------------------------------------------

Text-decoded binary bodies (multipart file uploads, zip archives) used to produce spurious pattern matches on artifact bytes, so binary uploads were blocked and their client IPs auto-banned. The sus-pattern engine now discards a regex match that is about to become a threat when the match comes from a registered noise-prone heuristic pattern (the shell-source family: glued backtick pairs, dollar substitutions, the shell keyword chain, quote splice, glob wildcard atoms, template fragments, LDAP paren conjunctions; the registry is `NOISE_PRONE_PATTERN_SOURCES` in the pattern table) and the scanned string is dense in binary artifact characters: control characters (except tab, newline, carriage return, plus DEL), Latin-1/Latin-Ext-A artifact bytes outside a small text allowlist, surrogateescape bytes and the Unicode replacement character, with at least 4 such characters inside the 64-character margin around the match. Signature patterns are deliberately never gated, so padded-payload recall (webshells, pickle opcodes, base64-fragmented parts) is unchanged. The check is an O(1) prefix-sum difference per match, built once per scanned string, and is invisible on pure text: a string with zero artifacts passes every match through unchanged, so accented European text, Cyrillic, CJK and every other non-Latin script keep full detection coverage. See `specs/06-suspatterns.md` ("Binary artifact density gate") for the exact definition; derived threats without a match position (timeouts, decode-budget exhaustion, semantic and JSON structural threats) are not filtered by this gate.

Printable-run islands for binary file parts
-------------------------------------------

The density gate suppresses noise-prone pattern matches near artifact bytes, but a non-gated pattern can still fire inside a compressed file part: in half a megabyte of deflate output the probability of a short attack-shaped printable fragment (for example the LDAP `)(` followed by `!`) reaches certainty, and a fragment that lands in a locally clean 64-character window is not gated. Instead of extending that whack-a-mole to every pattern, the scan input for the part is reduced before pattern matching ever runs. A multipart file-part payload whose binary artifact characters (the same set the density gate counts, via `build_binary_prefix`) make up at least a fifth of it is binary-dense and is reduced to its printable runs (`extract_binary_islands` in `guard_core/detection_engine/binary_islands.py`): runs of tab, newline, carriage return, ASCII 0x20-0x7E, and decoded non-ASCII printable characters, keeping only runs whose length reaches `detection_binary_min_run_length` (default 16) and scanning each retained run as its own scan value, so no pattern can match across the binary bytes that separate two runs, and no pair of sub-threshold matches can accumulate into a block across that gap. A part payload below the ratio (text uploads, small files, mostly-text documents) keeps its full scan, text parts without a filename are never reduced, and whole-body fallback scans (`_scan_blob_body`) are never reduced at all: raw-body signature coverage (pickle opcodes at scan-window boundaries, UTF-16/32 payloads routed through the wide-encoding preprocessor, null-byte LDAP shapes) is a deliberate contract the density gate already preserves, and content-level reduction would break it. Each retained run costs one scan value against `detection_max_scan_values` and its length against `detection_max_scan_chars`, so the existing budgets bound a payload that decomposes into many runs.

The effect on compressed data is that the printable runs it produces are almost never 16 characters long, so a large archive yields no scannable content at all and the false-positive rate stops growing with file size. Text genuinely embedded in a binary-dense file survives: a script inside a PDF's text sections, a stored path inside an archive, a padded webshell's code run, all form one long run that is scanned in full, and file names, multipart field names, and part headers are scanned regardless. Two things are given up, deliberately, and only for binary-dense part payloads: an attack pattern whose printable characters are shorter than the configured run length is not detected, and a pattern whose match would span embedded binary bytes (for example the null-byte LDAP shapes inside a file part) is not detected either; both remain detected in text payloads, which keep their full scan. Raising the threshold trades recall for fewer noise matches; lowering it toward 4 restores short-fragment detection at the cost of reintroducing statistical matches on large binary uploads.

___

Known Limitations
------------------

- **NoSQL operator detection.** Numeric range operators (`$gt`, `$gte`, `$lt`, `$lte` with a numeric literal) are not flagged as NoSQL injection: they are indistinguishable from legitimate range queries. Auth-bypass shapes (`$ne` null or boolean, `$gt ""`, `$regex`, `$where`, `$exists`, `$in`) are flagged. Use schema validation or route-level allowlisting for numeric fields.
- **SSRF via attacker-controlled DNS.** Any hostname can resolve to an internal IP at request time, and no request-body pattern can see a DNS answer. Use an egress-time resolved-IP check (DNS-rebinding-aware) for fields that accept arbitrary hostnames, not pattern matching alone.
- **Command execution aliases.** Node's `execFile`/`execFileSync`, Ruby's `Kernel#spawn` and backtick literals, Perl's list-form `system`, Go's `os/exec.Command`, PowerShell's `Invoke-Expression`, and any project-local wrapper function around any of these are not covered. Use a language-aware static analyzer or a runtime sandbox for code paths that execute external processes.
- **Python dynamic dispatch.** `os.__dict__ ['system'](...)`, `globals() ['os'].system(...)`, `operator.attrgetter(...)`, and chained `importlib` indirection are not covered. Avoid resolving dangerous stdlib callables from request-controlled strings; use an explicit allowlist of callable names if dynamic dispatch is required.
- **Dynamic code execution.** String-concatenated property access such as `window['ev'+'al']`, an alias bound earlier such as `var x = eval; x(...)`, and a non-literal argument such as `Function(atob(encoded))` are not covered. Use a Content-Security-Policy that disallows `unsafe-eval` as the enforcement layer; pattern matching cannot resolve an expression it does not evaluate.
- **Custom pattern validation timeout.** A custom pattern registered through `add_pattern` (directly, restored from Redis, or pushed by a dynamic rule) whose honest reach-probe measurement needs more than the shared wall-clock budget is refused with the timeout reason rather than accepted; simplify the pattern to bring it under that budget. When a pattern's probe enumeration alone would exceed that budget, a deterministic stride sample of the probe sets (every probe family and repeat site represented) is timed instead of the full enumeration. The budget is 40 seconds of CPU time on an unloaded host and scales by a measured load factor (ceiling 240 seconds). On macOS the accept or refuse verdict itself compares the child's retired-instruction count with a fixed budget, so it does not depend on the core type or the host's load; on every other platform it compares measured CPU time, normalized by the load factor, with the same budget.
- **Nested unbounded quantifiers are refused before timing.** A custom pattern whose group carries an unbounded quantifier and is itself unboundedly quantified (the `(x+)+` shape) is rejected with the dangerous-construct reason without a timed probe, even when a mandatory separator inside the group makes it linear; `^(?:/[^/]+)+/?$` is refused although it backtracks linearly. Rewrite such a pattern so the repeated group starts with its separator and the first segment stands alone, for example `^/[^/]+(?:/[^/]+)*/?$`. This is deliberate: exponential triggers are short and a probe can miss one, so a false rejection is preferred over a false acceptance.

___

Request Contexts per Category
-----------------------------

Every pattern category runs only on the request contexts it is scoped to. A payload in a context outside the category's set is never matched, whatever the pattern. The sets, as shipped:

| Category | Contexts |
|----------|----------|
| `cmd_injection` | `header`, `query_param`, `request_body` (the glued-shell substitution patterns also run on `url_path`) |
| `cms_probing` | `query_param`, `request_body`, `url_path` |
| `code_injection` | `header`, `query_param`, `request_body`, `url_path` |
| `deserialization` | `header`, `query_param`, `request_body`, `url_path` |
| `dir_traversal` | `header`, `query_param`, `request_body`, `url_path` |
| `file_inclusion` | `header`, `query_param`, `request_body`, `url_path` |
| `file_upload` | `header`, `query_param`, `request_body` |
| `http_split` | `header`, `query_param`, `request_body`, `url_path` |
| `ldap` | `header`, `query_param`, `request_body`, `url_path` |
| `nosql` | `header`, `query_param`, `request_body`, `url_path` |
| `path_traversal` | `header`, `query_param`, `request_body`, `url_path` |
| `proto_pollution` | `header`, `query_param`, `request_body`, `url_path` |
| `recon` | `query_param`, `request_body`, `url_path` (the whole-value path rows, whose leading separator is optional on a URL path, count on `query_param` and `request_body` only when the value starts with `/` or `\`) |
| `sensitive_file` | `query_param`, `request_body`, `url_path` |
| `sqli` | `header`, `query_param`, `request_body`, `url_path` (three noise-prone rows, the bare `ORDER BY n` terminator, the glued comment and the bare `EXEC sp_`/`xp_`, stay on `query_param` and `request_body`; a quote- or digit-prefixed `ORDER BY n` and a `;`- or quote-prefixed `EXEC` run everywhere) |
| `ssrf` | `header`, `query_param`, `request_body`, `url_path` |
| `template` | `header`, `query_param`, `request_body`, `url_path` |
| `xml` | `header`, `query_param`, `request_body`, `url_path` |
| `xss` | `header`, `query_param`, `request_body`, `url_path` |

Every category also runs on the `unknown` context, which is what a direct `SusPatternsManager.detect()` call without a context uses. Multipart parts, form fields and JSON values scan as `request_body`; the `Cookie` header scans one `name=value` pair at a time, as `header`; a matrix parameter or path segment scans as `url_path`. 4.0.0 reviewed the whole matrix pair by pair with the per-context benchmark: nineteen (category, context) pairs that were never scanned gained coverage where the malicious corpus fired and the benign corpus stayed clean (three of them extend an already-disclosed false-positive class into one more context, with the corpus ids named in the benchmark), `sqli` gained `header` and `url_path` with three noise-prone rows kept narrow at pattern level, and every pair still excluded (`cmd_injection` on paths beyond the substitution patterns, `file_upload` on paths, `cms_probing`, `recon` and `sensitive_file` on headers) is one where the malicious corpus gains nothing on that context. That benchmark (`tests/test_sus_patterns/test_detection_benchmark.py`, run by the Detection Gate workflow) now measures recall and false positives per context for every category, so a change to any set shows up as a number, not a surprise.
