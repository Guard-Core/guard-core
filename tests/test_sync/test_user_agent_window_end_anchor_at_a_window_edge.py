import re

from guard_core.sync._utils.detection_scan import (
    _MAX_USER_AGENT_MATCH_LENGTH,
    _USER_AGENT_WINDOW_STRIDE,
    _search_user_agent_windows,
)

EDGE = _MAX_USER_AGENT_MATCH_LENGTH
LAST_OWNED = _USER_AGENT_WINDOW_STRIDE - 1
END_ANCHORED_RUN = re.compile("x+$")


def test_an_end_anchored_run_cut_by_the_first_window_edge_is_not_a_match_mid_text() -> (
    None
):
    run = "x" * (EDGE - LAST_OWNED)
    in_the_middle = "y" * LAST_OWNED + run + "z" * 500
    at_the_end = "y" * LAST_OWNED + run

    assert _search_user_agent_windows(END_ANCHORED_RUN, in_the_middle) is None
    found = _search_user_agent_windows(END_ANCHORED_RUN, at_the_end)
    assert found is not None
    assert found.group() == run
