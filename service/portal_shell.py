import http.client
import re
import urllib.error
import urllib.request
from html import escape
from html.parser import HTMLParser

from contracts import json_object, native_attrs
from runtime_view import runtime as container


class LayoutUnavailable(RuntimeError):
    pass


class IdentityChanged(RuntimeError):
    pass


class _Layout(HTMLParser):
    def __init__(self, source: str) -> None:
        super().__init__(convert_charrefs=False)
        self.source = source
        self.offsets = [0]

        for line in source.split("\n")[:-1]:
            self.offsets.append(self.offsets[-1] + len(line) + 1)

        self.stack: list[tuple[str, str | None, int]] = []
        self.spans: dict[str, tuple[int, int]] = {}
        self.body: tuple[int, int, list[tuple[str, str | None]]] | None = None
        self.navbar = False
        self.feed(source)
        self.close()

        if self.stack:
            raise LayoutUnavailable("Native page is incomplete")

    def position(self) -> int:
        line, column = self.getpos()
        return self.offsets[line - 1] + column

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        start = self.position()
        marker = None

        if tag == "body":
            if self.body is not None:
                raise LayoutUnavailable("Native page structure is ambiguous")

            opening = self.get_starttag_text()

            if opening is None:
                raise LayoutUnavailable("Native page structure changed")

            self.body = (start, start + len(opening), attrs)

        if "identity-account-navbar" in (values.get("class") or "").split():
            self.navbar = True

        if values.get("id") == "main":
            marker = "main"
        elif tag == "div" and self.stack and self.stack[-1][:2] == ("main", "main"):
            marker = "login"
        elif tag == "title":
            marker = "title"
        elif tag == "footer" and self.stack and self.stack[-1][0] == "body":
            marker = "footer"

        if tag not in {
            "area",
            "base",
            "br",
            "col",
            "embed",
            "hr",
            "img",
            "input",
            "link",
            "meta",
            "param",
            "source",
            "track",
            "wbr",
        }:
            self.stack.append((tag, marker, start))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)

        if self.stack and self.stack[-1][0] == tag:
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        if not self.stack or self.stack[-1][0] != tag:
            raise LayoutUnavailable("Native page structure changed")

        _, marker, start = self.stack.pop()

        if not marker:
            return

        if marker in self.spans:
            raise LayoutUnavailable("Native page structure is ambiguous")

        self.spans[marker] = (start, self.source.index(">", self.position()) + 1)


def render(
    content: str,
    title: str,
    *,
    account: bool,
    bearer: str | None,
    subject: str | None,
) -> str:
    if (
        account
        and bearer is not None
        and (len(bearer) > 32768 or re.fullmatch(r"[A-Za-z0-9_.-]+", bearer) is None)
    ):
        raise IdentityChanged("Native session is unavailable")

    authenticated = account and bool(bearer)

    if authenticated and bearer and subject:
        try:
            identity = json_object(container.api("/v1/self", bearer))
            identity_attrs = native_attrs(json_object(identity["youare"])["attrs"])
        except urllib.error.HTTPError as error:
            error.close()

            if error.code in {401, 403}:
                raise IdentityChanged("Native session is unavailable") from error

            raise LayoutUnavailable("Native page is unavailable") from error
        except (
            OSError,
            http.client.HTTPException,
            ValueError,
            KeyError,
            TypeError,
        ) as error:
            raise LayoutUnavailable("Native identity is unavailable") from error

        if len(identity_attrs.get("uuid", [])) != 1:
            raise LayoutUnavailable("Native identity is unavailable")

        if identity_attrs.get("uuid") != [subject]:
            raise IdentityChanged("Native and portal identities differ")

    request = urllib.request.Request(
        container.URL + ("/ui/apps" if authenticated else "/ui/login"),
        headers={
            "Accept": "text/html",
            **(
                {"Authorization": "Bearer " + bearer}
                if authenticated and bearer
                else {}
            ),
        },
    )

    try:
        with container.opener().open(request, timeout=10) as response:
            raw = response.read(2 * 1024 * 1024 + 1)

            if (
                response.status != 200
                or not isinstance(raw, bytes)
                or len(raw) > 2 * 1024 * 1024
            ):
                raise LayoutUnavailable("Native page is unavailable")

            source = raw.decode("utf-8")
    except (OSError, UnicodeError, http.client.HTTPException) as error:
        raise LayoutUnavailable("Native page is unavailable") from error

    layout = _Layout(source)
    target = "main" if authenticated else "login"

    if (
        target not in layout.spans
        or "title" not in layout.spans
        or "footer" not in layout.spans
        or layout.body is None
        or (authenticated and not layout.navbar)
    ):
        raise LayoutUnavailable("Native page structure changed")

    start, end, attrs = layout.body
    body = dict(attrs)
    body["class"] = (body.get("class") or "") + (
        " identity-account" if account else " identity-auth"
    )
    body["data-auth-login"] = container.URL + "/ui/login"
    attributes = " ".join(
        name if value is None else name + '="' + escape(value, quote=True) + '"'
        for name, value in body.items()
    )
    replacements = [
        (
            *layout.spans[target],
            '<main id="main">' + content + "</main>" if authenticated else content,
        ),
        (*layout.spans["title"], "<title>" + escape(title) + "</title>"),
        (start, end, "<body " + attributes + ">"),
    ]

    for start, end, value in sorted(replacements, reverse=True):
        source = source[:start] + value + source[end:]

    if source.count("</head>") != 1:
        raise LayoutUnavailable("Native page structure changed")

    return source.replace(
        "</head>", '<script src="/assets/flow.js" defer></script></head>'
    )
