import asyncio as asyncio
import concurrent as concurrent
import functools as functools
import io as io
import ipaddress as ipaddress
import logging
import pickle as pickle
import re
import sys as sys
import time
import warnings
from collections.abc import Callable as Callable
from collections.abc import Iterator as Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime as datetime
from datetime import timezone as timezone
from typing import TYPE_CHECKING, TypedDict
from typing import NamedTuple as NamedTuple

from guard_core._lazy_patterns import module_attribute_lookup
from guard_core._utils.app_managers import AppManagers
from guard_core._utils.app_scope import (
    ScopedAgentHandler,
    ScopedRedisHandler,
    WeakableConfig,
    hold_config_until_adopted,
)
from guard_core._utils.detection_scan import (
    LazyPreview,
    _context_header_is_semantic_excluded,
    _whole_value_rows_only,
)
from guard_core._utils.sensitive_names import mask_name_shapes, masking_tracebacks
from guard_core.detection_engine import (
    ContentPreprocessor,
    PatternCompiler,
    PerformanceMonitor,
    SemanticAnalyzer,
)
from guard_core.detection_engine import (
    looks_like_binary_content as looks_like_binary_content,
)
from guard_core.detection_engine.compiler import (
    report_scan_success as report_scan_success,
)
from guard_core.detection_engine.compiler import (
    report_scan_timeout as report_scan_timeout,
)
from guard_core.detection_engine.compiler import (
    shared_regex_executor as shared_regex_executor,
)
from guard_core.detection_engine.scan_window import (
    bounded_finditer as bounded_finditer,
)
from guard_core.handlers._suspatterns_lazy_rows import (
    _BUILTIN_PATTERN_COMPILE_FLAGS as _BUILTIN_PATTERN_COMPILE_FLAGS,
)
from guard_core.handlers._suspatterns_ldap_ipv4 import (
    _LEGACY_IPV4_BLOCKED_NETWORKS,
    _LEGACY_IPV4_HOST_RE,
    _LEGACY_IPV4_PART_RE,
    _LOG4SHELL_JNDI_LOOKUP_RE,
    _MIN_BARE_DECIMAL_LEGACY_IPV4,
    ALWAYS_SCAN_HEADER_PATTERNS,
    _decode_legacy_ipv4_host,
    _decode_legacy_ipv4_part,
    _is_ambiguous_bare_decimal_port,
    _is_bare_decimal_legacy_ipv4_part,
    _is_blocked_legacy_ipv4,
    _ldap_breakout_backward_window,
    _ldap_breakout_forward_window,
    _ldap_filter_expression_forward_extent,
    _ldap_next_candidate_scan_limit,
    _ldap_paren_conjunction_is_injection,
    _ldap_wildcard_chain_is_injection,
    _legacy_ipv4_match_is_blocked,
)
from guard_core.handlers._suspatterns_matchers import (
    _ATTR_EQUALS_WHITESPACE_RE,
    _CMD_INJECTION_ASSIGNMENT_PREFIX_RE,
    _CMD_INJECTION_DOLLAR_BRACE_TERMINATOR_RE,
    _CMD_INJECTION_DOLLAR_PAREN_TERMINATOR_RE,
    _CMD_INJECTION_DOLLAR_SUBSTITUTION_RE,
    _FILE_UPLOAD_ATTR_EQUALS_WHITESPACE_RE,
    _FILE_UPLOAD_BENIGN_TERMINAL_ALTERNATION,
    _FILE_UPLOAD_BENIGN_TERMINAL_EXTENSIONS,
    _FILE_UPLOAD_DANGEROUS_EXT_ALTERNATION,
    _FILE_UPLOAD_DANGEROUS_EXTENSIONS,
    _FILE_UPLOAD_DECODED_TRUNCATION_RE,
    _FILE_UPLOAD_DOUBLE_EXT_ALTERNATION,
    _FILE_UPLOAD_DOUBLE_EXT_EXTENSIONS,
    _FILE_UPLOAD_DOUBLE_EXT_PREFIX_RE,
    _FILE_UPLOAD_DOUBLE_EXTENSION_RE,
    _FILE_UPLOAD_FILENAME_EQUALS_RE,
    _FILE_UPLOAD_NULL_OR_SEPARATOR_TRUNCATION_RE,
    _FILE_UPLOAD_QUOTE_RE,
    _FILE_UPLOAD_TRUNCATION_RE,
    _HTML_TAG_OPEN_RE,
    _LOAD_FILE_SCAN_TERMINATOR_RE,
    _PICKLE_GLOBAL_DOTTED_SEGMENTS_MAX,
    _PICKLE_GLOBAL_IDENT_MAX_LEN,
    _PICKLE_GLOBAL_NEWLINE_RE,
    _QUOTE_SPLICE_QUOTE_RUN_RE,
    _SQLI_LOAD_FILE_RE,
    _TEMPLATE_ASP_KEYWORD_RE,
    _TEMPLATE_CURLY_CALL_RE,
    _TEMPLATE_CURLY_KEYWORD_RE,
    _TEMPLATE_DOLLAR_BRACE_CALL_RE,
    _TEMPLATE_PERCENT_KEYWORD_RE,
    _brace_expansion_is_dangerous_command,
    _cmd_injection_dollar_scan_matches,
    _cmd_injection_shell_dash_c_finditer,
    _file_upload_double_extension_scan_matches,
    _file_upload_scan_window,
    _ldap_null_byte_attr_finditer,
    _ldap_null_byte_attr_name_start,
    _ldap_null_byte_value_start,
    _load_file_scan_matches,
    _pickle_global_chain_start,
    _pickle_global_first_valid_marker,
    _pickle_global_generic_finditer,
    _pickle_global_run_start,
    _quote_splice_finditer,
    _quote_splice_word_start,
    _template_asp_keyword_scan_matches,
    _template_curly_call_scan_matches,
    _template_curly_keyword_scan_matches,
    _template_dollar_brace_scan_matches,
    _template_hash_brace_scan_matches,
    _template_percent_keyword_scan_matches,
)
from guard_core.handlers._suspatterns_matchers import _PATTERNS as _MATCHERS_PATTERNS
from guard_core.handlers._suspatterns_opaque_token import (
    enter_scanned_value,
    leave_scanned_value,
)
from guard_core.handlers._suspatterns_pattern_table import (
    _PATTERN_DEFINITIONS,
    DETECTION_RECON_RAW_VIEW_PATTERN_SOURCES,
)
from guard_core.handlers._suspatterns_pickle import (
    _PICKLE_REDUCE_OR_BUILD_KEYS,
    _PICKLE_SURROGATEESCAPE_HIGH,
    _PICKLE_SURROGATEESCAPE_LOW,
    _pickle_global_candidate_is_injection,
    _pickle_global_prefix_is_opcode_stream,
    _pickle_global_suffix_reaches_reduce_or_build,
    _pickle_opcode_scan_window,
    _pickle_prefix_bounded_read,
    _pickle_prefix_bounded_readinto,
    _pickle_prefix_bounded_readline,
    _pickle_prefix_load_frame,
    _pickle_prefix_walk_from_start,
    _pickle_prefix_window_from_chars,
    _pickle_suffix_walk_reaches_reduce_or_build,
    _PickleOpcodePrefixResolutionBlocked,
    _PickleOpcodePrefixShortRead,
    _PickleOpcodePrefixUnpickler,
)
from guard_core.handlers._suspatterns_regex import (
    _CANDIDATE_REJECTION_VALIDATORS,
    _DECODE_BUDGET_EXHAUSTED_PATTERN,
    _WINDOWED_PATTERN_FINDERS,
    DETECTION_CATEGORY_WEIGHTS,
    DETECTION_PATTERN_WEIGHT_OVERRIDES,
    _build_regex_threat,
    _build_timeout_threat,
    _decode_budget_exhausted_threat,
    _first_accepted_regex_threat,
    _pattern_excluded_from_view,
    _pattern_should_be_skipped,
    _resolve_pattern_weight,
    _sanitize_for_reporting,
)
from guard_core.handlers._suspatterns_scan_windows import (
    _SCAN_WINDOW_BOUND_SOURCES,
    _SCAN_WINDOW_PATTERNS,
    _iter_scan_window_matches,
)
from guard_core.handlers._suspatterns_shell_sources import (
    _AMBIGUOUS_BACKTICK_INJECTION_CONTEXTS,
    _BACKTICK_WINDOW_DELIMITER_CHARS,
    _BRACE_EXPANSION_COMMAND_RE,
    _BRACE_EXPANSION_ITEM_RE,
    _CTX_CMD_INJECTION_WITH_URL_PATH,
    _CTX_LOG4SHELL,
    _GLOB_WILDCARD_ATOM_RE,
    _GLOB_WILDCARD_CHAR_RE,
    _GLOB_WILDCARD_PATH_RUN_RE,
    _GLUED_BACKTICK_CANDIDATE_RE,
    _GLUED_DOLLAR_SUBSTITUTION_CANDIDATE_RE,
    _PATTERN_SCAN_WINDOW_MATCHERS,
    _PY_DANGEROUS_METHOD_RE,
    _PY_DANGEROUS_MODULE_RE,
    _PY_GETATTR_INDIRECTION_RE,
    _PY_VARS_INDIRECTION_RE,
    _QUOTE_SPLICE_CANDIDATE_RE,
    _SHELL_SPECIAL_PARAMETER_NAMES,
    DETECTION_RAW_VIEW_PATTERN_SOURCES,
    DETECTION_URL_DECODED_VIEW_PATTERN_SOURCES,
    _glob_wildcard_scan_matches,
)
from guard_core.handlers._suspatterns_shell_sources import (
    _PATTERNS as _SHELL_SOURCES_PATTERNS,
)
from guard_core.handlers._suspatterns_shell_validators import (
    _GLOB_WILDCARD_COMMAND_SUFFIX_CHARS,
    _GLOB_WILDCARD_LETTER_RE,
    _GLOB_WILDCARD_VALUE_START_CONTEXTS,
    _backtick_pair_context_window,
    _backtick_pair_glued,
    _backtick_token_has_chained_shell_operators,
    _backtick_token_is_implausible_sql_identifier,
    _backtick_window_end,
    _backtick_window_start,
    _dollar_substitution_pair_backtick_quoted,
    _dollar_substitution_pair_is_injection,
    _dollar_substitution_token_is_implausible,
    _glob_wildcard_token_is_dangerous_command,
    _glob_wildcard_token_is_word_shaped,
    _glued_backtick_pair_is_injection,
    _quote_splice_token_is_dangerous_command,
    _strong_sql_keyword_glued_to_pair,
)
from guard_core.handlers._suspatterns_shell_validators import (
    _PATTERNS as _SHELL_VALIDATORS_PATTERNS,
)
from guard_core.handlers._suspatterns_sources import (
    _CMD_INJECTION_NEWLINE_SHELL_DASH_C_RE,
    _CMD_INJECTION_NODE_CHILD_PROCESS_RE,
    _CMD_INJECTION_PHP_ASSERT_VARIABLE_RE,
    _CMD_INJECTION_PYTHON_EXEC_FAMILY_RE,
    _CMD_INJECTION_SHELL_DASH_FLAG_RE,
    _CTX_ALL,
    _CTX_CMD_INJECTION,
    _CTX_CMS_PROBING,
    _CTX_CODE_INJECTION,
    _CTX_DESERIALIZATION,
    _CTX_DIR_TRAVERSAL,
    _CTX_FILE_INCLUSION,
    _CTX_FILE_UPLOAD,
    _CTX_HTTP_SPLIT,
    _CTX_LDAP,
    _CTX_NOSQL,
    _CTX_PATH_TRAVERSAL,
    _CTX_PROTO_POLLUTION,
    _CTX_RECON,
    _CTX_SENSITIVE_FILE,
    _CTX_SQLI,
    _CTX_SSRF,
    _CTX_TEMPLATE,
    _CTX_XML,
    _CTX_XSS,
    _DEFAULT_COMPILER_TIMEOUT,
    _DEFAULT_MAX_BODY_INSPECT_BYTES,
    _DEFAULT_MAX_FILE_INSPECT_BYTES,
    _DEFAULT_MAX_SCAN_LENGTH,
    _DESERIALIZATION_DOTNET_B64_RE,
    _DESERIALIZATION_JAVA_B64_RE,
    _DESERIALIZATION_PICKLE_B64_RE,
    _DESERIALIZATION_PICKLE_GLOBAL_GENERIC_RE,
    _DESERIALIZATION_PICKLE_OS_GLOBAL_RE,
    _DESERIALIZATION_RUBY_B64_RE,
    _DIR_TRAVERSAL_ETC_SENSITIVE_RE,
    _DIR_TRAVERSAL_PROC_ENVIRON_RE,
    _DIR_TRAVERSAL_VAR_LOG_RE,
    _DIR_TRAVERSAL_WINDOWS_INI_RE,
    _ENHANCED_CONFIG_REQUIRED_ATTRS,
    _FILE_INCLUSION_BARE_HOST_RE,
    _FILE_INCLUSION_HOST_LABEL_RE,
    _FILE_INCLUSION_JSON_VALUE_RE,
    _HTTP_SPLIT_CRLF_RE,
    _JS_DYNAMIC_EVAL_BRACKET_RE,
    _JS_DYNAMIC_EVAL_CTOR_GADGET_RE,
    _JS_DYNAMIC_EVAL_FUNCTION_CTOR_RE,
    _JS_DYNAMIC_EVAL_TIMER_STRING_ARG_RE,
    _LDAP_ATTR_DESC_RE,
    _LDAP_ATTR_EXTENSIBLE_MATCH_RE,
    _LDAP_BREAKOUT_BACKWARD_BOUNDARY_CHARS,
    _LDAP_BREAKOUT_FORWARD_BOUNDARY_CHARS,
    _LDAP_BREAKOUT_LOCAL_SCAN_CHARS,
    _LDAP_NULL_BYTE_ATTR_RE,
    _LDAP_NULL_BYTE_BARE_RE,
    _LDAP_NULL_BYTE_DECODED_ATTR_RE,
    _LDAP_NULL_BYTE_DECODED_BARE_RE,
    _LDAP_PAREN_BREAKOUT_RE,
    _LDAP_PAREN_CONJUNCTION_RE,
    _LDAP_WILDCARD_CHAIN_RE,
    _LDAP_WILDCARD_EQUALS_RE,
    _PATH_ONLY_CHAR_RE,
    _PATH_ONLY_PREFIX_RE,
    _PATH_ONLY_SEP_RE,
    _PATH_ONLY_SUFFIX_RE,
    _PATH_TRAVERSAL_DECODED_SHAPE_RE,
    _PATH_TRAVERSAL_ENCODED_DOT_RE,
    _PATH_TRAVERSAL_SEMICOLON_SEP_RE,
    _PICKLE_DOTTED_MODULE_RE,
    _PICKLE_IDENT_RE,
    _PICKLE_OPCODE_WORK_BUDGET_BYTES,
    _PROTO_POLLUTION_PROTOTYPE_ASSIGN_RE,
    _PROTO_POLLUTION_SET_PROTOTYPE_OF_RE,
    _SELECT_FROM_RE,
    _SELECT_STAR_RE,
    _SINGLE_LINE_PREFIX_RE,
    _SINGLE_LINE_SUFFIX_RE,
    _SQLI_COMMENT_TERMINATOR_RE,
    _SQLI_ORDER_BY_TERMINATOR_RE,
    _SQLI_TAUTOLOGY_RE,
    _SSRF_BARE_METADATA_ALIAS_RE,
    _SSTI_HASH_BRACE_SHAPE_RE,
    _TERMINAL_PATH_SUFFIX_RE,
    _TOP_LEVEL_PATH_PREFIX_RE,
    _WHERE_CLAUSE_RE,
    _XML_XXE_PUBLIC_EXTERNAL_DTD_RE,
    _XSS_JS_SCHEME_CTRL_CHAR_RE,
    ALL_DETECTION_CATEGORIES,
    CATEGORY_CONTEXT_MAP,
    _nested_path_pattern,
    _path_only_pattern,
    _regex_anomaly,
    _supports_enhanced_config,
)
from guard_core.handlers._suspatterns_sources import _PATTERNS as _SOURCES_PATTERNS
from guard_core.handlers._suspatterns_state import (
    _HTML_EVENT_HANDLER_ALTERNATION,
    _HTML_EVENT_HANDLER_ATTRS,
    _HTML_EVENT_HANDLER_ATTRS_PROVENANCE,
    _LEGACY_DETECTION_STATE,
    _build_enhanced_detection_state,
    _DetectionState,
)
from guard_core.handlers._suspatterns_views import (
    _LOST_BYTE_MARKERS,
    _SusPatternsViewsMixin,
)
from guard_core.handlers._suspatterns_xml_xxe import _PATTERNS as _XML_XXE_PATTERNS
from guard_core.handlers._suspatterns_xml_xxe import (
    _XML_XXE_CLASS12_BOUNDARY_RE,
    _XML_XXE_DOCTYPE_RE,
    _XML_XXE_PUBLIC_RE,
    _XML_XXE_QUOTE_CHARS,
    _xml_xxe_candidate_span,
    _xml_xxe_first_at_or_after,
    _xml_xxe_precompute,
    _xml_xxe_public_external_dtd_finditer,
    _xml_xxe_public_run_bounds,
    _xml_xxe_scheme_completion_end,
    _xml_xxe_valid_quote_completions,
)
from guard_core.protocols.agent_protocol import JsonValue

logger = masking_tracebacks(logging.getLogger("guard_core.handlers.suspatterns"))

_LEGACY_DETECTION_WARNING = (
    "Detection is running without a SecurityConfig (legacy mode): pass a "
    "SecurityConfig so the preprocessor and the configured pattern set "
    "apply; running unconfigured is deprecated and will be removed in a "
    "future major release."
)

_legacy_detection_warned = False


def _warn_if_legacy_detection(compiler: PatternCompiler | None) -> None:
    global _legacy_detection_warned
    if compiler is not None or _legacy_detection_warned:
        return
    _legacy_detection_warned = True
    warnings.warn(_LEGACY_DETECTION_WARNING, DeprecationWarning, stacklevel=3)
    logger.warning(_LEGACY_DETECTION_WARNING)


if TYPE_CHECKING:
    from guard_core._security_config_fields import RequestT
    from guard_core.models import SecurityConfig
    from guard_core.protocols.agent_protocol import AgentHandlerProtocol

__all__ = [
    "ALL_DETECTION_CATEGORIES",
    "ALWAYS_SCAN_HEADER_PATTERNS",
    "CATEGORY_CONTEXT_MAP",
    "DETECTION_CATEGORY_WEIGHTS",
    "DETECTION_PATTERN_WEIGHT_OVERRIDES",
    "DETECTION_RAW_VIEW_PATTERN_SOURCES",
    "DETECTION_RECON_RAW_VIEW_PATTERN_SOURCES",
    "DETECTION_URL_DECODED_VIEW_PATTERN_SOURCES",
    "SusPatternsManager",
    "_AMBIGUOUS_BACKTICK_INJECTION_CONTEXTS",
    "_ATTR_EQUALS_WHITESPACE_RE",
    "_BACKTICK_WINDOW_DELIMITER_CHARS",
    "_BRACE_EXPANSION_COMMAND_RE",
    "_BRACE_EXPANSION_ITEM_RE",
    "_BUILTIN_PATTERN_COMPILE_FLAGS",
    "_CANDIDATE_REJECTION_VALIDATORS",
    "_CMD_INJECTION_ASSIGNMENT_PREFIX_RE",
    "_CMD_INJECTION_DOLLAR_BRACE_TERMINATOR_RE",
    "_CMD_INJECTION_DOLLAR_PAREN_TERMINATOR_RE",
    "_CMD_INJECTION_DOLLAR_SUBSTITUTION_RE",
    "_CMD_INJECTION_NEWLINE_SHELL_DASH_C_RE",
    "_CMD_INJECTION_NODE_CHILD_PROCESS_RE",
    "_CMD_INJECTION_PHP_ASSERT_VARIABLE_RE",
    "_CMD_INJECTION_PYTHON_EXEC_FAMILY_RE",
    "_CMD_INJECTION_SHELL_DASH_FLAG_RE",
    "_CTX_ALL",
    "_CTX_CMD_INJECTION",
    "_CTX_CMD_INJECTION_WITH_URL_PATH",
    "_CTX_CMS_PROBING",
    "_CTX_CODE_INJECTION",
    "_CTX_DESERIALIZATION",
    "_CTX_DIR_TRAVERSAL",
    "_CTX_FILE_INCLUSION",
    "_CTX_FILE_UPLOAD",
    "_CTX_HTTP_SPLIT",
    "_CTX_LDAP",
    "_CTX_LOG4SHELL",
    "_CTX_NOSQL",
    "_CTX_PATH_TRAVERSAL",
    "_CTX_PROTO_POLLUTION",
    "_CTX_RECON",
    "_CTX_SENSITIVE_FILE",
    "_CTX_SQLI",
    "_CTX_SSRF",
    "_CTX_TEMPLATE",
    "_CTX_XML",
    "_CTX_XSS",
    "_DECODE_BUDGET_EXHAUSTED_PATTERN",
    "_DEFAULT_COMPILER_TIMEOUT",
    "_DEFAULT_MAX_BODY_INSPECT_BYTES",
    "_DEFAULT_MAX_FILE_INSPECT_BYTES",
    "_DEFAULT_MAX_SCAN_LENGTH",
    "_DESERIALIZATION_DOTNET_B64_RE",
    "_DESERIALIZATION_JAVA_B64_RE",
    "_DESERIALIZATION_PICKLE_B64_RE",
    "_DESERIALIZATION_PICKLE_GLOBAL_GENERIC_RE",
    "_DESERIALIZATION_PICKLE_OS_GLOBAL_RE",
    "_DESERIALIZATION_RUBY_B64_RE",
    "_DIR_TRAVERSAL_ETC_SENSITIVE_RE",
    "_DIR_TRAVERSAL_PROC_ENVIRON_RE",
    "_DIR_TRAVERSAL_VAR_LOG_RE",
    "_DIR_TRAVERSAL_WINDOWS_INI_RE",
    "_DetectionState",
    "_ENHANCED_CONFIG_REQUIRED_ATTRS",
    "_FILE_INCLUSION_BARE_HOST_RE",
    "_FILE_INCLUSION_HOST_LABEL_RE",
    "_FILE_INCLUSION_JSON_VALUE_RE",
    "_FILE_UPLOAD_ATTR_EQUALS_WHITESPACE_RE",
    "_FILE_UPLOAD_BENIGN_TERMINAL_ALTERNATION",
    "_FILE_UPLOAD_BENIGN_TERMINAL_EXTENSIONS",
    "_FILE_UPLOAD_DANGEROUS_EXTENSIONS",
    "_FILE_UPLOAD_DANGEROUS_EXT_ALTERNATION",
    "_FILE_UPLOAD_DECODED_TRUNCATION_RE",
    "_FILE_UPLOAD_DOUBLE_EXTENSION_RE",
    "_FILE_UPLOAD_DOUBLE_EXT_ALTERNATION",
    "_FILE_UPLOAD_DOUBLE_EXT_EXTENSIONS",
    "_FILE_UPLOAD_DOUBLE_EXT_PREFIX_RE",
    "_FILE_UPLOAD_FILENAME_EQUALS_RE",
    "_FILE_UPLOAD_NULL_OR_SEPARATOR_TRUNCATION_RE",
    "_FILE_UPLOAD_QUOTE_RE",
    "_FILE_UPLOAD_TRUNCATION_RE",
    "_GLOB_WILDCARD_ATOM_RE",
    "_GLOB_WILDCARD_CHAR_RE",
    "_GLOB_WILDCARD_COMMAND_SUFFIX_CHARS",
    "_GLOB_WILDCARD_LETTER_RE",
    "_GLOB_WILDCARD_PATH_RUN_RE",
    "_GLOB_WILDCARD_VALUE_START_CONTEXTS",
    "_GLUED_BACKTICK_CANDIDATE_RE",
    "_GLUED_DOLLAR_SUBSTITUTION_CANDIDATE_RE",
    "_HTML_EVENT_HANDLER_ALTERNATION",
    "_HTML_EVENT_HANDLER_ATTRS",
    "_HTML_EVENT_HANDLER_ATTRS_PROVENANCE",
    "_HTML_TAG_OPEN_RE",
    "_HTTP_SPLIT_CRLF_RE",
    "_JS_DYNAMIC_EVAL_BRACKET_RE",
    "_JS_DYNAMIC_EVAL_CTOR_GADGET_RE",
    "_JS_DYNAMIC_EVAL_FUNCTION_CTOR_RE",
    "_JS_DYNAMIC_EVAL_TIMER_STRING_ARG_RE",
    "_LDAP_ATTR_DESC_RE",
    "_LDAP_ATTR_EXTENSIBLE_MATCH_RE",
    "_LDAP_BREAKOUT_BACKWARD_BOUNDARY_CHARS",
    "_LDAP_BREAKOUT_FORWARD_BOUNDARY_CHARS",
    "_LDAP_BREAKOUT_LOCAL_SCAN_CHARS",
    "_LDAP_NULL_BYTE_ATTR_RE",
    "_LDAP_NULL_BYTE_BARE_RE",
    "_LDAP_NULL_BYTE_DECODED_ATTR_RE",
    "_LDAP_NULL_BYTE_DECODED_BARE_RE",
    "_LDAP_PAREN_BREAKOUT_RE",
    "_LDAP_PAREN_CONJUNCTION_RE",
    "_LDAP_WILDCARD_CHAIN_RE",
    "_LDAP_WILDCARD_EQUALS_RE",
    "_LEGACY_DETECTION_STATE",
    "_LEGACY_IPV4_BLOCKED_NETWORKS",
    "_LEGACY_IPV4_HOST_RE",
    "_LEGACY_IPV4_PART_RE",
    "_LOAD_FILE_SCAN_TERMINATOR_RE",
    "_LOG4SHELL_JNDI_LOOKUP_RE",
    "_MIN_BARE_DECIMAL_LEGACY_IPV4",
    "_PATH_ONLY_CHAR_RE",
    "_PATH_ONLY_PREFIX_RE",
    "_PATH_ONLY_SEP_RE",
    "_PATH_ONLY_SUFFIX_RE",
    "_PATH_TRAVERSAL_DECODED_SHAPE_RE",
    "_PATH_TRAVERSAL_ENCODED_DOT_RE",
    "_PATH_TRAVERSAL_SEMICOLON_SEP_RE",
    "_PATTERN_SCAN_WINDOW_MATCHERS",
    "_PICKLE_DOTTED_MODULE_RE",
    "_PICKLE_GLOBAL_DOTTED_SEGMENTS_MAX",
    "_PICKLE_GLOBAL_IDENT_MAX_LEN",
    "_PICKLE_GLOBAL_NEWLINE_RE",
    "_PICKLE_IDENT_RE",
    "_PICKLE_OPCODE_WORK_BUDGET_BYTES",
    "_PICKLE_REDUCE_OR_BUILD_KEYS",
    "_PICKLE_SURROGATEESCAPE_HIGH",
    "_PICKLE_SURROGATEESCAPE_LOW",
    "_PROTO_POLLUTION_PROTOTYPE_ASSIGN_RE",
    "_PROTO_POLLUTION_SET_PROTOTYPE_OF_RE",
    "_PY_DANGEROUS_METHOD_RE",
    "_PY_DANGEROUS_MODULE_RE",
    "_PY_GETATTR_INDIRECTION_RE",
    "_PY_VARS_INDIRECTION_RE",
    "_PickleOpcodePrefixResolutionBlocked",
    "_PickleOpcodePrefixShortRead",
    "_PickleOpcodePrefixUnpickler",
    "_QUOTE_SPLICE_CANDIDATE_RE",
    "_QUOTE_SPLICE_QUOTE_RUN_RE",
    "_SCAN_WINDOW_BOUND_SOURCES",
    "_SCAN_WINDOW_PATTERNS",
    "_SELECT_FROM_RE",
    "_SELECT_STAR_RE",
    "_SHELL_SPECIAL_PARAMETER_NAMES",
    "_SINGLE_LINE_PREFIX_RE",
    "_SINGLE_LINE_SUFFIX_RE",
    "_SQLI_COMMENT_TERMINATOR_RE",
    "_SQLI_LOAD_FILE_RE",
    "_SQLI_ORDER_BY_TERMINATOR_RE",
    "_SQLI_TAUTOLOGY_RE",
    "_SSRF_BARE_METADATA_ALIAS_RE",
    "_SSTI_HASH_BRACE_SHAPE_RE",
    "_TEMPLATE_ASP_KEYWORD_RE",
    "_TEMPLATE_CURLY_CALL_RE",
    "_TEMPLATE_CURLY_KEYWORD_RE",
    "_TEMPLATE_DOLLAR_BRACE_CALL_RE",
    "_TEMPLATE_PERCENT_KEYWORD_RE",
    "_TERMINAL_PATH_SUFFIX_RE",
    "_TOP_LEVEL_PATH_PREFIX_RE",
    "_WHERE_CLAUSE_RE",
    "_WINDOWED_PATTERN_FINDERS",
    "_XML_XXE_CLASS12_BOUNDARY_RE",
    "_XML_XXE_DOCTYPE_RE",
    "_XML_XXE_PUBLIC_EXTERNAL_DTD_RE",
    "_XML_XXE_PUBLIC_RE",
    "_XML_XXE_QUOTE_CHARS",
    "_XSS_JS_SCHEME_CTRL_CHAR_RE",
    "_backtick_pair_context_window",
    "_backtick_pair_glued",
    "_backtick_token_has_chained_shell_operators",
    "_backtick_token_is_implausible_sql_identifier",
    "_backtick_window_end",
    "_backtick_window_start",
    "_brace_expansion_is_dangerous_command",
    "_build_enhanced_detection_state",
    "_build_regex_threat",
    "_build_timeout_threat",
    "_cmd_injection_dollar_scan_matches",
    "_cmd_injection_shell_dash_c_finditer",
    "_decode_budget_exhausted_threat",
    "_decode_legacy_ipv4_host",
    "_decode_legacy_ipv4_part",
    "_dollar_substitution_pair_backtick_quoted",
    "_dollar_substitution_pair_is_injection",
    "_dollar_substitution_token_is_implausible",
    "_file_upload_double_extension_scan_matches",
    "_file_upload_scan_window",
    "_first_accepted_regex_threat",
    "_glob_wildcard_scan_matches",
    "_glob_wildcard_token_is_dangerous_command",
    "_glob_wildcard_token_is_word_shaped",
    "_glued_backtick_pair_is_injection",
    "_is_ambiguous_bare_decimal_port",
    "_is_bare_decimal_legacy_ipv4_part",
    "_is_blocked_legacy_ipv4",
    "_iter_scan_window_matches",
    "_ldap_breakout_backward_window",
    "_ldap_breakout_forward_window",
    "_ldap_filter_expression_forward_extent",
    "_ldap_next_candidate_scan_limit",
    "_ldap_null_byte_attr_finditer",
    "_ldap_null_byte_attr_name_start",
    "_ldap_null_byte_value_start",
    "_ldap_paren_conjunction_is_injection",
    "_ldap_wildcard_chain_is_injection",
    "_legacy_ipv4_match_is_blocked",
    "_load_file_scan_matches",
    "_nested_path_pattern",
    "_path_only_pattern",
    "_pattern_excluded_from_view",
    "_pattern_should_be_skipped",
    "_pickle_global_candidate_is_injection",
    "_pickle_global_chain_start",
    "_pickle_global_first_valid_marker",
    "_pickle_global_generic_finditer",
    "_pickle_global_prefix_is_opcode_stream",
    "_pickle_global_run_start",
    "_pickle_global_suffix_reaches_reduce_or_build",
    "_pickle_opcode_scan_window",
    "_pickle_prefix_bounded_read",
    "_pickle_prefix_bounded_readinto",
    "_pickle_prefix_bounded_readline",
    "_pickle_prefix_load_frame",
    "_pickle_prefix_walk_from_start",
    "_pickle_prefix_window_from_chars",
    "_pickle_suffix_walk_reaches_reduce_or_build",
    "_quote_splice_finditer",
    "_quote_splice_token_is_dangerous_command",
    "_quote_splice_word_start",
    "_regex_anomaly",
    "_resolve_pattern_weight",
    "_sanitize_for_reporting",
    "_strong_sql_keyword_glued_to_pair",
    "_supports_enhanced_config",
    "_template_asp_keyword_scan_matches",
    "_template_curly_call_scan_matches",
    "_template_curly_keyword_scan_matches",
    "_template_dollar_brace_scan_matches",
    "_template_hash_brace_scan_matches",
    "_template_percent_keyword_scan_matches",
    "_xml_xxe_candidate_span",
    "_xml_xxe_first_at_or_after",
    "_xml_xxe_precompute",
    "_xml_xxe_public_external_dtd_finditer",
    "_xml_xxe_public_run_bounds",
    "_xml_xxe_scheme_completion_end",
    "_xml_xxe_valid_quote_completions",
    "logger",
    "active_sus_patterns",
    "scanning_with",
    "sus_patterns_handler",
    "sus_patterns_manager_for",
]

_LAZY_REEXPORTS = (
    "_BACKTICK_WINDOW_DELIMITER_RE",
    "_BARE_SHELL_PARAMETER_NAME_RE",
    "_BRACE_EXPANSION_LETTER_RE",
    "_BRACE_EXPANSION_WORD_ITEM_RE",
    "_CMD_INJECTION_ASSIGNMENT_TOKEN_RE",
    "_CMD_INJECTION_DOLLAR_BRACE_PREFIX_RE",
    "_CMD_INJECTION_DOLLAR_PAREN_PREFIX_RE",
    "_CMD_INJECTION_NEWLINE_SHELL_DASH_C_COMPILED_RE",
    "_DESERIALIZATION_PICKLE_GLOBAL_GENERIC_COMPILED_RE",
    "_GLOB_WILDCARD_COMMAND_BOUNDARY_PREFIX_RE",
    "_GLUED_BACKTICK_ASCII_WORD_RE",
    "_IMPLAUSIBLE_DOLLAR_PAREN_TOKEN_CHARS_RE",
    "_IMPLAUSIBLE_SQL_IDENTIFIER_CHARS_RE",
    "_LDAP_BREAKOUT_ATTACK_TOKEN_RE",
    "_LDAP_BREAKOUT_WILDCARD_CLAUSE_END_RE",
    "_LDAP_FILTER_EXPRESSION_STRUCTURE_RE",
    "_LDAP_NULL_BYTE_ATTR_COMPILED_RE",
    "_LDAP_NULL_BYTE_ATTR_CONTINUATION_CHAR_RE",
    "_LDAP_NULL_BYTE_ATTR_LEAD_CHAR_RE",
    "_LDAP_NULL_BYTE_DECODED_ATTR_COMPILED_RE",
    "_LDAP_NULL_BYTE_DECODED_TAIL_RE",
    "_LDAP_NULL_BYTE_TAIL_RE",
    "_LDAP_NULL_BYTE_VALUE_CHAR_RE",
    "_LDAP_PAREN_CONJUNCTION_FOLLOWUP_ATTR_RE",
    "_LDAP_PAREN_CONJUNCTION_FOLLOWUP_SYMBOL_RE",
    "_LOAD_FILE_SCAN_PREFIX_RE",
    "_PICKLE_GLOBAL_IDENT_FULL_RE",
    "_PICKLE_GLOBAL_IDENT_START_RE",
    "_PICKLE_GLOBAL_NON_MODULE_CHAR_RE",
    "_QUOTE_SPLICE_CANDIDATE_COMPILED_RE",
    "_QUOTE_SPLICE_WORD_CHAR_RE",
    "_SHELL_CHAIN_OPERATOR_RE",
    "_SHELL_METACHARACTER_WINDOW_RE",
    "_SHELL_TEXT_PRINTABLE_ASCII_RE",
    "_STRONG_SQL_KEYWORD_GLUED_PREFIX_RE",
    "_STRONG_SQL_KEYWORD_GLUED_SUFFIX_RE",
    "_TEMPLATE_ASP_PREFIX_RE",
    "_TEMPLATE_ASP_TERMINATOR_RE",
    "_TEMPLATE_CURLY_PREFIX_RE",
    "_TEMPLATE_CURLY_TERMINATOR_RE",
    "_TEMPLATE_DOLLAR_BRACE_PREFIX_RE",
    "_TEMPLATE_DOLLAR_BRACE_TERMINATOR_RE",
    "_TEMPLATE_PERCENT_PREFIX_RE",
    "_TEMPLATE_PERCENT_TERMINATOR_RE",
    "_XML_XXE_CLASS3_BOUNDARY_RE",
    "_XML_XXE_PUBLIC_EXTERNAL_DTD_COMPILED_RE",
    "_XML_XXE_SCHEME_RE",
    "_XML_XXE_W3_ORG_RE",
)
__all__ += _LAZY_REEXPORTS


SEMANTIC_ATTACK_TYPE_TO_CATEGORY: dict[str, str] = {
    "xss": "xss",
    "sql": "sqli",
    "command": "cmd_injection",
    "path": "path_traversal",
    "template": "template",
    "suspicious": "custom",
}


_Threat = dict[str, JsonValue]


class DetectionResult(TypedDict):
    is_threat: bool
    threat_score: float
    threats: list[_Threat]
    context: str
    original_length: int
    processed_length: int
    execution_time: float
    detection_method: str
    timeouts: list[str]
    correlation_id: str | None


def _collect_threat_categories(threats: list[_Threat]) -> list[str]:
    from guard_core._utils.detection_result_builders import _threat_category

    categories: list[str] = []
    for threat in threats:
        category = _threat_category(threat)
        if category is None:
            continue
        if threat.get("type") == "semantic":
            category = SEMANTIC_ATTACK_TYPE_TO_CATEGORY.get(category, category)
        if category not in categories:
            categories.append(category)
    return categories


def _drop_view_duplicate_threats(
    seen_threats: list[_Threat],
    new_threats: list[_Threat],
    new_matched: list[str],
) -> tuple[list[_Threat], list[str]]:
    # Threats and matched patterns are parallel lists (one append per match), so
    # a raw-view sighting of a pattern over text the processed views already
    # matched is the same evidence and must not inflate the threat score.
    seen = {(threat.get("pattern"), threat.get("match")) for threat in seen_threats}
    kept_threats: list[_Threat] = []
    kept_matched: list[str] = []
    for threat, pattern in zip(new_threats, new_matched, strict=True):
        key = (threat.get("pattern"), threat.get("match"))
        if key in seen:
            continue
        seen.add(key)
        kept_threats.append(threat)
        kept_matched.append(pattern)
    return kept_threats, kept_matched


def _merge_raw_view_results(
    threats: list[_Threat],
    matched_patterns: list[str],
    timeouts: list[str],
    raw_results: tuple[list[_Threat], list[str], list[str]],
) -> tuple[list[_Threat], list[str], list[str]]:
    # The raw view rescans rows that already ran on the processed views, so a
    # row matching both views on the same text must be reported once.
    raw_threats, raw_matched, raw_timeouts = raw_results
    if not raw_threats:
        # a view without a threat adds nothing (its timeouts come with a threat)
        return threats, matched_patterns, timeouts
    raw_threats, raw_matched = _drop_view_duplicate_threats(
        threats, raw_threats, raw_matched
    )
    return (
        threats + raw_threats,
        matched_patterns + raw_matched,
        timeouts + [t for t in raw_timeouts if t not in timeouts],
    )


class SusPatternsManager(_SusPatternsViewsMixin):
    _instance = None
    # The default manager serves the first app's config without owning it.
    _config: "WeakableConfig[SecurityConfig | None] | None" = WeakableConfig()

    _pattern_definitions: list[tuple[str, frozenset[str], str]] = _PATTERN_DEFINITIONS

    patterns: list[str] = [p[0] for p in _pattern_definitions]

    custom_patterns: set[str]

    compiled_patterns: list[tuple[re.Pattern, frozenset[str], str]]
    compiled_custom_patterns: set[tuple[re.Pattern, frozenset[str], str]]
    # Each descriptor serves the slot from the app scope in force.
    redis_handler = ScopedRedisHandler()
    agent_handler = ScopedAgentHandler()
    _detection_state: _DetectionState

    def __new__(
        cls: type["SusPatternsManager"], config: object = None
    ) -> "SusPatternsManager":
        if cls._instance is None:
            cls._instance = cls._fresh()
            if config is not None:
                # A manager built by hand owns its config until an app adopts it.
                hold_config_until_adopted(cls._instance, config, "_config")
            if _supports_enhanced_config(config):
                cls._instance._detection_state = _build_enhanced_detection_state(
                    config, cls._instance
                )
        return cls._instance

    @classmethod
    def _fresh(cls: type["SusPatternsManager"]) -> "SusPatternsManager":
        instance = super().__new__(cls)
        instance.custom_patterns = set()
        instance.compiled_custom_patterns = set()
        instance.redis_handler = None
        instance.agent_handler = None
        instance._detection_state = _LEGACY_DETECTION_STATE
        return instance

    @classmethod
    def _for_app(
        cls: type["SusPatternsManager"], config: object
    ) -> "SusPatternsManager":
        instance = cls._fresh()
        instance.patterns = [definition[0] for definition in cls._pattern_definitions]
        object.__setattr__(instance, "_config", config)
        instance._sensitive_headers_union = frozenset()
        instance._sensitive_params_union = frozenset()
        instance._sensitive_body_fields_union = frozenset()
        if _supports_enhanced_config(config):
            instance.configure(config)
        return instance

    @property
    def _compiler(self) -> PatternCompiler | None:
        return self._detection_state.compiler

    @_compiler.setter
    def _compiler(self, value: PatternCompiler | None) -> None:
        self._detection_state = self._detection_state._replace(compiler=value)

    @property
    def _preprocessor(self) -> ContentPreprocessor | None:
        return self._detection_state.preprocessor

    @_preprocessor.setter
    def _preprocessor(self, value: ContentPreprocessor | None) -> None:
        self._detection_state = self._detection_state._replace(preprocessor=value)

    @property
    def _semantic_analyzer(self) -> SemanticAnalyzer | None:
        return self._detection_state.semantic_analyzer

    @_semantic_analyzer.setter
    def _semantic_analyzer(self, value: SemanticAnalyzer | None) -> None:
        self._detection_state = self._detection_state._replace(semantic_analyzer=value)

    @property
    def _performance_monitor(self) -> PerformanceMonitor | None:
        return self._detection_state.performance_monitor

    @_performance_monitor.setter
    def _performance_monitor(self, value: PerformanceMonitor | None) -> None:
        self._detection_state = self._detection_state._replace(
            performance_monitor=value
        )

    @property
    def _semantic_threshold(self) -> float:
        return self._detection_state.semantic_threshold

    @_semantic_threshold.setter
    def _semantic_threshold(self, value: float) -> None:
        self._detection_state = self._detection_state._replace(semantic_threshold=value)

    @property
    def _threat_score_threshold(self) -> float:
        return self._detection_state.threat_score_threshold

    @_threat_score_threshold.setter
    def _threat_score_threshold(self, value: float) -> None:
        self._detection_state = self._detection_state._replace(
            threat_score_threshold=value
        )

    async def initialize_agent(self, agent_handler: "AgentHandlerProtocol") -> None:
        self.agent_handler = agent_handler

    async def _semantic_threats_of_views(
        self,
        context: str,
        processed_content: str,
        dropped_view: str | None,
        original_content: str,
        state: _DetectionState,
    ) -> list[dict]:
        if _whole_value_rows_only.get() or _context_header_is_semantic_excluded(
            context
        ):
            return []
        semantic_threats, semantic_score = await self._check_semantic_threats(
            processed_content, state=state, raw_content=original_content
        )
        if dropped_view is None:
            return semantic_threats
        dropped_threats, dropped_score = await self._check_semantic_threats(
            dropped_view, state=state, raw_content=original_content
        )
        return dropped_threats if dropped_score > semantic_score else semantic_threats

    async def detect(
        self,
        content: str,
        ip_address: str,
        context: str = "unknown",
        correlation_id: str | None = None,
        enabled_categories: set[str] | None = None,
        *,
        content_preview: "str | LazyPreview | None" = None,
    ) -> DetectionResult:
        """Scan ``content`` against every pattern.

        Raises ``BodyReadFailedError`` when a scan gets no regex worker within
        ``detection_compiler_timeout``: the content was not fully scanned.
        """
        scanned_value = enter_scanned_value(content)
        try:
            return await self._detect_in_scanned_value(
                content,
                ip_address,
                context,
                correlation_id,
                enabled_categories,
                content_preview=content_preview,
            )
        finally:
            leave_scanned_value(scanned_value)

    async def _detect_in_scanned_value(
        self,
        content: str,
        ip_address: str,
        context: str,
        correlation_id: str | None,
        enabled_categories: set[str] | None,
        *,
        content_preview: "str | LazyPreview | None",
    ) -> DetectionResult:
        execution_start = time.monotonic()
        state = self._resolve_state(None)
        _warn_if_legacy_detection(state.compiler)

        (
            processed_content,
            decode_budget_exhausted,
            precomputed_decoded,
        ) = await self._preprocess_content(content, correlation_id, state=state)

        regex_threats, matched_patterns, timeouts = await self._check_regex_patterns(
            processed_content,
            ip_address,
            correlation_id,
            context,
            enabled_categories,
            state=state,
            raw_view_only=False if state.preprocessor else None,
        )

        if state.preprocessor:
            raw_view_results = await self._check_raw_view_patterns(
                content,
                ip_address,
                context,
                correlation_id,
                enabled_categories,
                state,
                state.preprocessor,
            )
            regex_threats, matched_patterns, timeouts = _merge_raw_view_results(
                regex_threats, matched_patterns, timeouts, raw_view_results
            )

        dropped_view = await self._comment_dropped_view(
            precomputed_decoded, processed_content, state
        )
        if dropped_view is not None:
            dropped_view_results = await self._check_comment_dropped_view_patterns(
                dropped_view,
                ip_address,
                context,
                correlation_id,
                enabled_categories,
                state,
            )
            regex_threats, matched_patterns, timeouts = _merge_raw_view_results(
                regex_threats, matched_patterns, timeouts, dropped_view_results
            )

        decoded_view_threat = await self._check_decoded_view_path_traversal(
            processed_content, content, context, enabled_categories, state
        )
        if decoded_view_threat:
            regex_threats = regex_threats + [decoded_view_threat]
            matched_patterns = matched_patterns + [
                _PATH_TRAVERSAL_DECODED_SHAPE_RE.pattern
            ]

        # lost-byte gate: U+FFFD or a surrogate-escaped overlong lead byte
        if any(map(processed_content.__contains__, _LOST_BYTE_MARKERS)):
            lost_byte_view_results = (
                await self._check_lost_overlong_bytes_view_patterns(
                    processed_content,
                    ip_address,
                    context,
                    correlation_id,
                    enabled_categories,
                    state,
                )
            )
            regex_threats, matched_patterns, timeouts = _merge_raw_view_results(
                regex_threats, matched_patterns, timeouts, lost_byte_view_results
            )

        (
            url_decoded_threats,
            url_decoded_matched,
            url_decoded_timeouts,
            url_decoded_budget_exhausted,
        ) = await self._check_url_decoded_view_patterns(
            content,
            ip_address,
            context,
            correlation_id,
            enabled_categories,
            state,
            precomputed_decoded=precomputed_decoded,
            precomputed_decode_budget_exhausted=decode_budget_exhausted,
        )
        regex_threats = regex_threats + url_decoded_threats
        matched_patterns = matched_patterns + url_decoded_matched
        timeouts = timeouts + url_decoded_timeouts

        if decode_budget_exhausted | url_decoded_budget_exhausted:
            exhaustion_threat = _decode_budget_exhausted_threat()
            regex_threats = regex_threats + [exhaustion_threat]
            matched_patterns = matched_patterns + [_DECODE_BUDGET_EXHAUSTED_PATTERN]

        floor_views = [processed_content]
        (
            short_base64_threats,
            short_base64_matched,
            short_base64_timeouts,
        ) = await self._check_short_base64_additive_view_patterns(
            content,
            ip_address,
            context,
            correlation_id,
            enabled_categories,
            state,
            floor_views,
        )
        regex_threats = regex_threats + short_base64_threats
        matched_patterns = matched_patterns + short_base64_matched
        timeouts = timeouts + short_base64_timeouts

        regex_threats, matched_patterns = await self._with_ssrf_floor(
            regex_threats,
            matched_patterns,
            timeouts,
            floor_views,
            precomputed_decoded,
            processed_content,
            ip_address,
            correlation_id,
            context,
            enabled_categories,
            state,
        )

        semantic_threats = await self._semantic_threats_of_views(
            context, processed_content, dropped_view, content, state
        )

        threats = regex_threats + semantic_threats
        is_threat = (
            _regex_anomaly(regex_threats) >= state.threat_score_threshold
        ) | bool(semantic_threats)

        threat_score = await self._calculate_threat_score(
            regex_threats, semantic_threats
        )

        total_execution_time = time.monotonic() - execution_start

        if state.performance_monitor:
            await state.performance_monitor.record_metric(
                pattern="overall_detection",
                execution_time=total_execution_time,
                content_length=len(content),
                matched=is_threat,
                timeout=False,
                agent_handler=self._events_agent_handler,
                correlation_id=correlation_id,
            )

        detection_method = "enhanced" if state.compiler else "legacy"

        if is_threat:
            await self._send_threat_event(
                matched_patterns,
                semantic_threats,
                ip_address,
                context,
                content,
                threat_score,
                threats,
                regex_threats,
                timeouts,
                total_execution_time,
                correlation_id,
                detection_method,
                content_preview=content_preview,
            )

        return {
            "is_threat": is_threat,
            "threat_score": threat_score,
            "threats": threats,
            "context": context,
            "original_length": len(content),
            "processed_length": len(floor_views[0]),
            "execution_time": total_execution_time,
            "detection_method": detection_method,
            "timeouts": timeouts,
            "correlation_id": correlation_id,
        }

    async def _send_threat_event(
        self,
        matched_patterns: list,
        semantic_threats: list,
        ip_address: str,
        context: str,
        content: str,
        threat_score: float,
        threats: list,
        regex_threats: list,
        timeouts: list,
        execution_time: float,
        correlation_id: str | None,
        detection_method: str | None = None,
        content_preview: "str | LazyPreview | None" = None,
    ) -> None:
        from guard_core._utils.detection_scan import (
            _redact_pattern_source,
            _resolve_preview,
        )
        from guard_core.core.events.event_types import EVENT_PATTERN_DETECTED

        if detection_method is None:
            detection_method = "enhanced" if self._compiler else "legacy"

        pattern_info = "unknown"
        if matched_patterns:
            pattern_info = matched_patterns[0]
        elif semantic_threats:
            pattern_info = f"semantic:{semantic_threats[0]['attack_type']}"

        resolved_preview = _resolve_preview(content_preview)
        preview_source = resolved_preview if resolved_preview is not None else content
        capped_preview = (
            preview_source[:100] if len(preview_source) > 100 else preview_source
        )

        threat_categories = _collect_threat_categories(threats)

        pattern_matched = _redact_pattern_source(pattern_info, self)
        sent_context = mask_name_shapes(context)

        await self._send_pattern_event(
            event_type=EVENT_PATTERN_DETECTED,
            ip_address=ip_address,
            action_taken="threat_detected",
            reason=f"Threat detected in {sent_context}",
            pattern_matched=pattern_matched,
            pattern=pattern_matched,
            context=sent_context,
            content_preview=_sanitize_for_reporting(capped_preview),
            threat_score=threat_score,
            threats=len(threats),
            regex_threats=len(regex_threats),
            semantic_threats=len(semantic_threats),
            timeouts=len(timeouts),
            detection_method=detection_method,
            execution_time_ms=int(execution_time * 1000),
            correlation_id=correlation_id,
            threat_categories=threat_categories,
            category=threat_categories[0] if threat_categories else None,
            consumer_fields=lambda: self._consumer_fields(matched_patterns),
        )

    def _consumer_fields(self, matched_patterns: list) -> dict[str, object]:
        """The request endpoint and the dynamic-rule attribution of a detection
        event, built only when an agent consumes it."""
        from guard_core._utils.detection_scan import _scanned_request_endpoint
        from guard_core._utils.rule_attribution import pattern_attribution
        from guard_core._utils.scan_route_template import (
            scanned_request_route_template_fields,
        )

        return {
            "endpoint": _scanned_request_endpoint(),
            **scanned_request_route_template_fields(),
            **pattern_attribution(
                self._scan_config(),
                matched_patterns[0] if matched_patterns else None,
            ),
        }

    async def detect_pattern_match(
        self,
        content: str,
        ip_address: str,
        context: str = "unknown",
        correlation_id: str | None = None,
    ) -> tuple[bool, str | None]:
        """Whether ``content`` matches a pattern, and which.

        Raises ``BodyReadFailedError`` as ``detect()`` does.
        """
        from guard_core._utils.detection_scan import _redact_pattern_source

        result = await self.detect(content, ip_address, context, correlation_id)

        if result["is_threat"]:
            if result["threats"]:
                threat = result["threats"][0]
                if threat["type"] == "regex":
                    return True, _redact_pattern_source(str(threat["pattern"]), self)
                elif threat["type"] == "semantic":
                    return True, f"semantic:{threat.get('attack_type', 'suspicious')}"
            return True, "unknown"

        return False, None


sus_patterns_handler = SusPatternsManager()

_APP_PATTERN_MANAGERS: AppManagers[SusPatternsManager] = AppManagers("suspatterns")


def sus_patterns_manager_for(
    config: "SecurityConfig[RequestT]", bind: bool = False
) -> SusPatternsManager:
    """The pattern manager of the app built from config.

    The module-level ``sus_patterns_handler`` serves the first app and every app
    on its Redis prefix. Any other app (another prefix, or no Redis) gets a manager
    of its own (custom patterns, detection state, Redis handler), found by config
    identity. ``bind`` (the app's handler set) decides; the rest look it up. A
    configured manager parks itself on its config, where the request path reads it
    without a lookup. The compiled built-in rows, the regex thread pool and the
    log-redaction name sets stay process-wide.
    """
    if not bind:
        return _APP_PATTERN_MANAGERS.find(config, sus_patterns_handler)
    return _APP_PATTERN_MANAGERS.bind(
        config, sus_patterns_handler, lambda: SusPatternsManager._for_app(config)
    )


_active_sus_patterns: ContextVar[SusPatternsManager | None] = ContextVar(
    "guard_core_active_sus_patterns", default=None
)


def active_sus_patterns() -> SusPatternsManager:
    """The manager a caller scans with: the one set by ``scanning_with``, else
    the module-level default. The engine's own request path passes its manager
    down as an argument and never reads this."""
    return _active_sus_patterns.get() or sus_patterns_handler


@contextmanager
def scanning_with(manager: SusPatternsManager) -> Iterator[None]:
    token = _active_sus_patterns.set(manager)
    try:
        yield
    finally:
        _active_sus_patterns.reset(token)


__getattr__ = module_attribute_lookup(
    _MATCHERS_PATTERNS,
    _SHELL_SOURCES_PATTERNS,
    _SHELL_VALIDATORS_PATTERNS,
    _SOURCES_PATTERNS,
    _XML_XXE_PATTERNS,
)
