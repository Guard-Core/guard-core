import random

_BOUNDARIES = [
    "B%d",
    "b%d x",
    "a.b*+%d",
    "%d ",
    "--%d",
    "qé%d",
    "L" * 60 + "%d",
    "A-%d",
    "(%d)",
    "z/%d=",
    "%d\t",
]
_KINDS = [
    "text",
    "text",
    "multi",
    "multi",
    "msg",
    "digest",
    "status",
    "nobound",
    "related",
    "octet",
    "hdr_odd",
]
_TEXT_HEADERS = [
    "Content-Type: text/plain",
    "",
    'Content-Disposition: form-data; name="f"',
    "Content-Type: text/plain\r\n"
    'Content-Disposition: form-data; name="f"; filename="a"',
]
_ODD_HEADERS = [
    'X-é: vé\r\nContent-Disposition: form-data; name="é"',
    'Content-Disposition: form-data; name="a\udcff"',
    "Content-Type:\r\n text/plain;\r\n charset=x",
    " : bad",
    "no colon line",
    "Content-Type: multipart/mixed;\r\n boundary=Z",
    "From x\r\nContent-Type: text/plain",
]
_NO_BOUNDARY = [
    "Content-Type: multipart/mixed",
    "Content-Type: multipart/mixed; charset=x",
    'Content-Type: multipart/mixed; boundary=""',
]
_HEADER_ENDS = ["\r\n\r\n", "\r\n\r\n", "\n\n", "\r\r", "\r\n\n", "\r\n \r\n\r\n"]
_BOUNDARY_LOOKALIKES = [
    "--%s",
    "--%s--",
    "--%s  ",
    "--%sX",
    " --%s",
    "x--%s",
    "--%s\t--",
]
_EOLS = ["\r\n", "\n", "\r"]
_BODY_ENDS = ["", "\r\n", "\n", "\r", "\r\n\r\n"]
_PADDING = 66


class RandomMultipartTrees:
    # Random multipart trees with odd boundaries, mixed line ends, missing closes,
    # digests, delivery-status blocks, message/rfc822 parts and non-ASCII headers, each
    # forced past 64 declarations. The draw order is fixed: a seed gives the same cases.
    def __init__(self, seed: int, with_status: bool) -> None:
        self._rnd = random.Random(seed)
        self._with_status = with_status
        self._count = 0

    def _boundary(self, index: int) -> str:
        template = self._rnd.choice(_BOUNDARIES)
        return template % index if "%d" in template else template

    def _declaration(self, boundary: str, style: int) -> str:
        if style == 1:
            quoted = any(char in boundary for char in ' ;,()/=\t"')
            return f'boundary="{boundary}"' if quoted else f"boundary={boundary}"
        if style == 2:
            return f'BOUNDARY="{boundary}"'
        if style == 3:
            return f'boundary="{boundary}"; charset=x'
        return f'boundary="{boundary}"'

    def _filler(self, parent_boundaries: list[str]) -> str:
        lines: list[str] = []
        for _ in range(self._rnd.randint(0, 3)):
            chance = self._rnd.random()
            if chance < 0.25 and parent_boundaries:
                lines.append(
                    self._rnd.choice(_BOUNDARY_LOOKALIKES)
                    % self._rnd.choice(parent_boundaries)
                )
            elif chance < 0.4:
                lines.append("Content-Type: multipart/mixed; boundary=ZZ")
            elif chance < 0.5:
                lines.append("")
            else:
                lines.append("t" + str(self._rnd.randint(0, 99)))
        return self._rnd.choice(_EOLS).join(lines) + self._rnd.choice(_BODY_ENDS)

    def _multi_body(self, depth: int, boundary: str, parent: list[str]) -> str:
        boundaries = [boundary, *parent]
        text = self._rnd.choice(["", "pre\r\n", "pre", "\r\n"])
        for _ in range(self._rnd.randint(0, 4)):
            text += (
                "--"
                + boundary
                + self._rnd.choice(["", "", " ", "\t"])
                + self._rnd.choice(["\r\n", "\r\n", "\n", "\r"])
                + self._part(depth - 1, boundaries)
                + self._rnd.choice(_BODY_ENDS)
            )
        chance = self._rnd.random()
        if chance < 0.7:
            text += (
                "--"
                + boundary
                + "--"
                + self._rnd.choice(["", " ", "\r\n", "\n"])
                + self._rnd.choice(["", "epi\r\n", "\r\n"])
            )
        elif chance < 0.85:
            text += "--" + boundary + "--\r\n"
        return text

    def _part(self, depth: int, parent: list[str]) -> str:
        kind = self._rnd.choice(_KINDS)
        if not self._with_status and kind == "status":
            kind = "text"
        if depth <= 0 and kind in ("multi", "digest", "related"):
            kind = "text"
        self._count += 1
        if kind == "text":
            header = self._rnd.choice(_TEXT_HEADERS)
            body = self._filler(parent)
        elif kind in ("multi", "digest", "related"):
            boundary = self._boundary(self._count + self._rnd.randint(0, 5))
            subtype = {"multi": "mixed", "digest": "digest", "related": "related"}[kind]
            declaration = self._declaration(boundary, self._rnd.randint(0, 3))
            header = f"Content-Type: multipart/{subtype}; {declaration}"
            body = self._multi_body(depth, boundary, parent)
        elif kind == "msg":
            header = "Content-Type: message/rfc822"
            body = self._part(depth - 1, parent) if depth > 0 else "Subject: s\r\n\r\nx"
        elif kind == "status":
            header = "Content-Type: message/delivery-status"
            body = (
                "Reporting-MTA: dns;x\r\n\r\nFinal-Recipient: rfc822;y\r\n"
                "Action: failed\r\n" + self._rnd.choice(["", "\r\n", "\r\n\r\n"])
            )
        elif kind == "nobound":
            header = self._rnd.choice(_NO_BOUNDARY)
            body = self._filler(parent)
        elif kind == "octet":
            header = (
                "Content-Type: application/octet-stream\r\n"
                "Content-Transfer-Encoding: base64"
            )
            body = "QUJD\r\n"
        else:
            header = self._rnd.choice(_ODD_HEADERS)
            body = self._filler(parent)
        if header:
            return header + self._rnd.choice(_HEADER_ENDS) + body
        return self._rnd.choice(["\r\n", "\n", ""]) + body

    def case(self) -> tuple[str, str]:
        self._count = 0
        top = self._boundary(0)
        content_type = (
            f"multipart/form-data; {self._declaration(top, self._rnd.randint(0, 3))}"
        )
        body = self._multi_body(self._rnd.randint(1, 5), top, [])
        padding = "".join(
            f"--{top}\r\nContent-Type: message/rfc822\r\n\r\nSubject: s\r\n\r\nx\r\n"
            for _ in range(_PADDING)
        )
        cut = self._rnd.randint(0, len(body))
        if self._rnd.random() < 0.5:
            glue = "\r\n" if cut and body[cut - 1] != "\n" else ""
            return content_type, body[:cut] + glue + padding + body[cut:]
        return content_type, padding + body
