from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import requests

_TOTAL_BOUND_EXCEEDED = "Cloud IP ranges download exceeded the total time bound"


def get_within_total(
    session: requests.Session,
    url: str,
    total: float,
    headers: dict[str, str] | None = None,
    allow_redirects: bool = True,
) -> requests.Response:
    from guard_core.sync.handlers._ipinfo_download_cut import (
        DownloadCut,
        RecordingAdapter,
    )

    cut = DownloadCut(total)
    adapter = RecordingAdapter(cut)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    cut.arm()
    try:
        response = session.get(
            url, headers=headers, timeout=total, allow_redirects=allow_redirects
        )
    except Exception as error:
        if cut.stop():
            raise TimeoutError(_TOTAL_BOUND_EXCEEDED) from error
        raise
    if cut.stop():
        raise TimeoutError(_TOTAL_BOUND_EXCEEDED)
    return response
