from unittest.mock import patch

from guard_core.sync.detection_engine.preprocessor import ContentPreprocessor


def test_building_a_preprocessor_compiles_no_pattern() -> None:
    ContentPreprocessor()

    with patch("guard_core.sync.detection_engine.preprocessor.re.compile") as compile_:
        ContentPreprocessor()
        ContentPreprocessor(max_content_length=50, preserve_attack_patterns=False)

    assert compile_.call_count == 0


def test_two_preprocessors_share_the_same_compiled_indicators() -> None:
    first = ContentPreprocessor(max_content_length=100)
    second = ContentPreprocessor(max_content_length=9000, correlation_id="other")

    assert len(first.compiled_indicators) == 25
    pairs = zip(first.compiled_indicators, second.compiled_indicators, strict=True)
    assert all(a is b for a, b in pairs)


def test_changing_one_preprocessors_indicators_leaves_the_next_untouched() -> None:
    first = ContentPreprocessor()
    first.compiled_indicators.clear()
    first.attack_indicators.append("x")

    second = ContentPreprocessor()

    assert len(second.compiled_indicators) == 25
    assert len(second.attack_indicators) == 25
