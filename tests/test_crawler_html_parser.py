"""Pruebas del extractor de enlaces/formularios/scripts (html_parser.py)."""
from __future__ import annotations

from vulnforge.core.crawler.html_parser import parse_html


def test_extracts_links():
    html = '<html><body><a href="/a">A</a><a href="https://x.test/b">B</a></body></html>'
    page = parse_html(html)
    assert page.links == ["/a", "https://x.test/b"]


def test_extracts_title():
    html = "<html><head><title>Mi Pagina</title></head><body></body></html>"
    page = parse_html(html)
    assert page.title == "Mi Pagina"


def test_extracts_form_with_fields():
    html = """
    <form action="/login" method="post">
        <input name="usuario" type="text">
        <input name="clave" type="password">
        <button name="submit">Entrar</button>
    </form>
    """
    page = parse_html(html)
    assert len(page.forms) == 1
    form = page.forms[0]
    assert form["action"] == "/login"
    assert form["method"] == "POST"
    assert form["fields"] == ["usuario", "clave", "submit"]


def test_extracts_script_src():
    html = '<script src="/static/app.js"></script>'
    page = parse_html(html)
    assert page.scripts == ["/static/app.js"]


def test_ignores_inputs_without_name():
    html = '<form action="/x"><input type="text"></form>'
    page = parse_html(html)
    assert page.forms[0]["fields"] == []


def test_malformed_html_does_not_raise():
    html = "<html><body><a href='/a'>sin cerrar<form"
    page = parse_html(html)  # no debe lanzar excepcion
    assert isinstance(page.links, list)


def test_multiple_forms_are_independent():
    html = (
        '<form action="/f1"><input name="x"></form>'
        '<form action="/f2"><input name="y"></form>'
    )
    page = parse_html(html)
    assert len(page.forms) == 2
    assert page.forms[0]["fields"] == ["x"]
    assert page.forms[1]["fields"] == ["y"]
