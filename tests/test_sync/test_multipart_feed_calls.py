import pytest

from guard_core.sync._utils import body_form_scan
from tests.multipart_measure_child import run_both

_PACKAGE = body_form_scan.__name__.removesuffix("._utils.body_form_scan")
_BOUNDARY = "B1"


def _flat_body(size: int) -> str:
    return (
        f'--{_BOUNDARY}\r\nContent-Disposition: form-data; name="file"; '
        'filename="a.txt"\r\nContent-Type: text/plain\r\n\r\n'
        + "lorem ipsum " * (size // 12)
        + f"\r\n--{_BOUNDARY}--\r\n"
    )


@pytest.mark.parametrize("form", ["str", "bytes"])
@pytest.mark.parametrize("size", [19571, 52631, 341771])
def test_a_multipart_scan_makes_no_more_calls_than_the_standard_8_kib_feed(
    size: int, form: str
) -> None:
    # Calls are counted in a fresh process per side under a fixed clock, the request
    # run once unmeasured first, so the count is exact: the same on every run. The
    # reader made about six calls more than the standard feed for every 8 KiB piece.
    cell = {"label": "flat", "body": _flat_body(size), "form": form, "cap": None}

    ((ours, reference),) = run_both(_PACKAGE, [cell])

    print(f"MARGIN flat {size} {form} calls", ours["calls"] - reference["calls"])
    assert ours["calls"] <= reference["calls"]
