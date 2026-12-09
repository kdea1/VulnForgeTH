"""Extraccion de enlaces, formularios y scripts de una pagina HTML.

Usa `html.parser.HTMLParser` de la libreria estandar (sin dependencias
nuevas). Es deliberadamente tolerante: HTML real suele venir mal
formado, y el objetivo es extraer tantas pistas utiles como sea posible,
no validar el documento.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser


@dataclass
class ParsedPage:
    title: str = ""
    links: list[str] = field(default_factory=list)
    forms: list[dict] = field(default_factory=list)  # {action, method, fields: [str, ...]}
    scripts: list[str] = field(default_factory=list)


class _PageHTMLParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.result = ParsedPage()
        self._in_title = False
        self._current_form: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attrs_dict = {k: (v or "") for k, v in attrs}
        tag = tag.lower()

        if tag == "a" and attrs_dict.get("href"):
            self.result.links.append(attrs_dict["href"])
        elif tag == "form":
            self._current_form = {
                "action": attrs_dict.get("action", ""),
                "method": attrs_dict.get("method", "GET").upper(),
                "fields": [],
            }
            self.result.forms.append(self._current_form)
        elif tag in ("input", "select", "textarea", "button") and self._current_form is not None:
            name = attrs_dict.get("name")
            if name:
                self._current_form["fields"].append(name)
        elif tag == "script" and attrs_dict.get("src"):
            self.result.scripts.append(attrs_dict["src"])
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "form":
            self._current_form = None
        elif tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.result.title += data


def parse_html(html_text: str) -> ParsedPage:
    parser = _PageHTMLParser()
    try:
        parser.feed(html_text)
    except Exception:
        # HTML severamente roto: se devuelve lo que se pudo extraer antes del error.
        pass
    return parser.result
