"""Pruebas de la deteccion pasiva de listado de directorios expuesto
(core.scanner.passive.rules.check_directory_listing_exposed)."""
from __future__ import annotations

from vulnforge.core.scanner.finding import PassiveExchange
from vulnforge.core.scanner.passive.rules import check_directory_listing_exposed


def _exchange(body: str, content_type: str = "text/html") -> PassiveExchange:
    return PassiveExchange(
        transaction_id=1, method="GET", url="http://objetivo.test/backups/",
        request_headers={}, response_headers={"Content-Type": content_type},
        response_body=body, status_code=200,
    )


def test_apache_style_autoindex_is_flagged():
    html = """
    <html><head><title>Index of /backups</title></head>
    <body><h1>Index of /backups</h1>
    <a href="../">Parent Directory</a>
    <a href="db_2024.sql.gz">db_2024.sql.gz</a>
    </body></html>
    """
    findings = check_directory_listing_exposed(_exchange(html))
    assert len(findings) == 1
    assert findings[0].rule_id == "directory-listing-exposed"
    assert findings[0].severity == "medium"


def test_python_http_server_style_listing_is_flagged():
    html = """
    <html><head><title>Directory listing for /backups/</title></head>
    <body><h1>Directory listing for /backups/</h1><hr>
    <ul><li><a href="db_2024.sql.gz">db_2024.sql.gz</a></li></ul>
    </body></html>
    """
    findings = check_directory_listing_exposed(_exchange(html))
    assert len(findings) == 1


def test_ordinary_page_titled_index_of_articles_is_not_flagged():
    html = "<html><head><title>Index of articles about cooking</title></head><body>Hola</body></html>"
    findings = check_directory_listing_exposed(_exchange(html))
    assert findings == []


def test_non_html_response_is_ignored():
    findings = check_directory_listing_exposed(_exchange('{"a": 1}', content_type="application/json"))
    assert findings == []
