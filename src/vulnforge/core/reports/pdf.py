"""Exporta un `ReportData` a PDF con la identidad de VulnForgeTH:
portada oscura con el logo, encabezado/pie de marca en cada pagina,
resumen ejecutivo con nivel de riesgo, tarjetas y grafico de severidad,
y una ficha por hallazgo con la franja del color de su severidad.

Todo el texto que viene de los datos (titulos, URLs, evidencia,
descripciones, notas) se ESCAPA antes de entrar a un Paragraph de
reportlab: Paragraph interpreta un mini-HTML y, sin escapar, borraba en
silencio la evidencia que parecia una etiqueta (un payload XSS como
'"><svg onload=x>' quedaba como '">' en el informe al cliente).

El logo se dibuja con primitivas de reportlab (no con Qt), para que
este modulo de `core` siga sin depender de la interfaz.
"""
from __future__ import annotations

import html
from pathlib import Path

from reportlab.graphics.charts.barcharts import HorizontalBarChart
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    Flowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from vulnforge.core.classification import OWASP_2021, classify, owasp_coverage
from vulnforge.core.reports.branding import ReportBranding
from vulnforge.core.reports.generator import ReportData, ReportFinding

PAGE_W, PAGE_H = A4

BRAND_CYAN = colors.HexColor("#22d3ee")
BRAND_CYAN_INK = colors.HexColor("#0e7490")  # cian mas oscuro, legible impreso sobre blanco
BRAND_PURPLE = colors.HexColor("#a855f7")
BRAND_PURPLE_INK = colors.HexColor("#7e22ce")
NAVY = colors.HexColor("#0b0d1c")
INK = colors.HexColor("#1b1f33")
MUTED = colors.HexColor("#5f6680")
RULE = colors.HexColor("#e3e5ee")

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"]
_SEVERITY_RANK = {s: i for i, s in enumerate(_SEVERITY_ORDER)}
_SEVERITY_LABELS = {
    "critical": "Critica", "high": "Alta", "medium": "Media", "low": "Baja", "informational": "Informativa",
}
_SEVERITY_COLORS = {
    "critical": colors.HexColor("#c7303f"),
    "high": colors.HexColor("#e0763f"),
    "medium": colors.HexColor("#d4a72c"),
    "low": colors.HexColor("#6d72e8"),
    "informational": colors.HexColor("#8b90a8"),
}
# Hallazgos descartados por el analista no cuentan para el riesgo general.
_EXCLUDED_FROM_RISK = {"false_positive", "ignored", "resolved"}


def _t(value: str | None) -> str:
    """Escapa texto de datos para un Paragraph (y conserva saltos de linea)."""
    return html.escape(value or "-").replace("\n", "<br/>")


def _tint(color: colors.Color, amount: float) -> colors.Color:
    """Mezcla `color` con blanco: amount=0.1 -> fondo muy tenue de ese color."""
    return colors.Color(
        1 - (1 - color.red) * amount, 1 - (1 - color.green) * amount, 1 - (1 - color.blue) * amount
    )


def overall_risk(report: ReportData) -> str | None:
    """Severidad mas alta entre los hallazgos vigentes (no descartados)."""
    active = [f.severity for f in report.findings if f.status not in _EXCLUDED_FROM_RISK]
    if not active:
        return None
    return min(active, key=lambda s: _SEVERITY_RANK.get(s, 99))


# --- Dibujo de marca -----------------------------------------------------
def _gradient_rect(canv, x, y, w, h, start=BRAND_CYAN, end=BRAND_PURPLE) -> None:
    canv.saveState()
    path = canv.beginPath()
    path.rect(x, y, w, h)
    canv.clipPath(path, stroke=0, fill=0)
    canv.linearGradient(x, y, x + w, y, (start, end), extend=False)
    canv.restoreState()


def _draw_logo(canv, x: float, y: float, size: float, custom_logo_path: str = "") -> None:
    """Gema hexagonal 3D (misma geometria que el logo SVG de la app, en un
    espacio de 64 unidades), con caras planas que imitan su iluminacion.

    Si `custom_logo_path` apunta a una imagen propia (white-label, ver
    core.reports.branding), se dibuja esa en vez de la gema - si la
    imagen no se puede leer, cae silenciosamente al logo por defecto en
    vez de romper la generacion del informe.
    """
    if custom_logo_path:
        try:
            from reportlab.lib.utils import ImageReader

            img = ImageReader(custom_logo_path)
            iw, ih = img.getSize()
            scale = size / max(iw, ih)
            draw_w, draw_h = iw * scale, ih * scale
            canv.drawImage(
                img, x + (size - draw_w) / 2, y + (size - draw_h) / 2, draw_w, draw_h,
                mask="auto", preserveAspectRatio=True,
            )
            return
        except Exception:
            pass

    s = size / 64.0

    def pt(px, py):
        return x + px * s, y + (64 - py) * s

    def poly(points, fill):
        canv.setFillColor(fill)
        path = canv.beginPath()
        path.moveTo(*pt(*points[0]))
        for p in points[1:]:
            path.lineTo(*pt(*p))
        path.close()
        canv.drawPath(path, stroke=0, fill=1)

    P = [(32, 4), (55.38, 17.5), (55.38, 44.5), (32, 58), (8.62, 44.5), (8.62, 17.5)]
    Q = [(32, 12), (48.45, 21.5), (48.45, 40.5), (32, 50), (15.55, 40.5), (15.55, 21.5)]
    facet_colors = ["#d4adfd", "#9333ea", "#531489", "#0f4a5d", "#1aa3bd", "#86eef8"]
    for i, hexcolor in enumerate(facet_colors):
        j = (i + 1) % 6
        poly([P[i], P[j], Q[j], Q[i]], colors.HexColor(hexcolor))
    poly(Q, colors.HexColor("#140f2e"))

    canv.saveState()
    canv.setLineCap(1)
    canv.setLineJoin(1)
    canv.setLineWidth(5.5 * s)
    canv.setStrokeColor(colors.HexColor("#05040d"))
    v_shadow = canv.beginPath()
    v_shadow.moveTo(*pt(22.6, 25.6)); v_shadow.lineTo(*pt(33, 43.6)); v_shadow.lineTo(*pt(43.4, 25.6))
    canv.drawPath(v_shadow, stroke=1, fill=0)
    canv.setStrokeColor(BRAND_CYAN)
    v = canv.beginPath()
    v.moveTo(*pt(21.5, 24)); v.lineTo(*pt(32, 42.2)); v.lineTo(*pt(42.5, 24))
    canv.drawPath(v, stroke=1, fill=0)
    canv.setLineWidth(1.4 * s)
    canv.setStrokeColor(colors.white)
    canv.setStrokeAlpha(0.45)
    hl = canv.beginPath()
    hl.moveTo(*pt(21.2, 23.4)); hl.lineTo(*pt(31.7, 41.6)); hl.lineTo(*pt(42.2, 23.4))
    canv.drawPath(hl, stroke=1, fill=0)
    canv.setStrokeAlpha(1)
    canv.setFillColor(BRAND_CYAN)
    canv.setFillAlpha(0.35)
    canv.circle(*pt(32, 18.2), 5.5 * s, stroke=0, fill=1)
    canv.setFillAlpha(1)
    canv.setFillColor(colors.white)
    canv.circle(*pt(32, 18.2), 2.2 * s, stroke=0, fill=1)
    canv.restoreState()


class GradientRule(Flowable):
    """Linea en el degradado de marca (debajo de los titulos de seccion)."""

    def __init__(self, width: float, height: float = 2.2):
        super().__init__()
        self.width, self.height = width, height

    def wrap(self, *_args):
        return self.width, self.height + 4

    def draw(self):
        _gradient_rect(self.canv, 0, 2, self.width, self.height)


# --- Plantillas de pagina -------------------------------------------------
def _cover_page(report: ReportData, branding: ReportBranding | None = None):
    branding = branding or ReportBranding()
    brand_name = branding.firm_name or "VulnForgeTH"
    accent = colors.HexColor(branding.accent_color) if branding.accent_color else BRAND_CYAN
    footer_text = branding.footer_text or "Documento confidencial - uso exclusivo del cliente y del equipo autorizado"

    def draw(canv, _doc):
        canv.saveState()
        canv.setFillColor(NAVY)
        canv.rect(0, 0, PAGE_W, PAGE_H, stroke=0, fill=1)
        _gradient_rect(canv, 0, PAGE_H - 10, PAGE_W, 10)
        _gradient_rect(canv, 0, 0, PAGE_W, 6)

        _draw_logo(canv, PAGE_W / 2 - 70, PAGE_H - 330, 140, custom_logo_path=branding.logo_path)

        canv.setFillColor(colors.white)
        canv.setFont("Helvetica-Bold", 30)
        canv.drawCentredString(PAGE_W / 2, PAGE_H - 390, "Informe de auditoria")
        canv.drawCentredString(PAGE_W / 2, PAGE_H - 425, "de seguridad")
        canv.setFillColor(accent)
        canv.setFont("Helvetica-Bold", 17)
        canv.drawCentredString(PAGE_W / 2, PAGE_H - 470, report.project_name)
        canv.setFillColor(colors.HexColor("#a9adc1"))
        canv.setFont("Helvetica", 10.5)
        canv.drawCentredString(PAGE_W / 2, PAGE_H - 492, f"Generado: {report.generated_at}")

        risk = overall_risk(report)
        risk_text = f"RIESGO GENERAL: {_SEVERITY_LABELS[risk].upper()}" if risk else "SIN HALLAZGOS VIGENTES"
        risk_color = _SEVERITY_COLORS[risk] if risk else colors.HexColor("#2f9e66")
        badge_w, badge_h = 260, 34
        bx, by = PAGE_W / 2 - badge_w / 2, PAGE_H - 560
        canv.setFillColor(risk_color)
        canv.roundRect(bx, by, badge_w, badge_h, 10, stroke=0, fill=1)
        canv.setFillColor(colors.white)
        canv.setFont("Helvetica-Bold", 13)
        canv.drawCentredString(PAGE_W / 2, by + 12, risk_text)

        canv.setFont("Helvetica-Bold", 14)
        canv.setFillColor(colors.white)
        canv.drawCentredString(PAGE_W / 2, 70, brand_name)
        canv.setFont("Helvetica", 9)
        canv.setFillColor(colors.HexColor("#8b90a8"))
        canv.drawCentredString(PAGE_W / 2, 54, footer_text)
        canv.restoreState()

    return draw


def _content_page(report: ReportData, branding: ReportBranding | None = None):
    branding = branding or ReportBranding()
    brand_name = branding.firm_name or "VulnForgeTH"
    footer_text = branding.footer_text or "Confidencial - uso exclusivo del cliente"

    def draw(canv, doc):
        canv.saveState()
        _gradient_rect(canv, 0, PAGE_H - 5, PAGE_W, 5)
        _draw_logo(canv, doc.leftMargin, PAGE_H - 42, 22, custom_logo_path=branding.logo_path)
        canv.setFont("Helvetica-Bold", 9.5)
        canv.setFillColor(INK)
        canv.drawString(doc.leftMargin + 28, PAGE_H - 30, brand_name)
        canv.setFont("Helvetica", 8.5)
        canv.setFillColor(MUTED)
        canv.drawRightString(PAGE_W - doc.rightMargin, PAGE_H - 30, f"Informe de seguridad - {report.project_name}")
        canv.setStrokeColor(RULE)
        canv.setLineWidth(0.6)
        canv.line(doc.leftMargin, PAGE_H - 48, PAGE_W - doc.rightMargin, PAGE_H - 48)

        canv.line(doc.leftMargin, 42, PAGE_W - doc.rightMargin, 42)
        canv.setFont("Helvetica", 8)
        canv.drawString(doc.leftMargin, 30, footer_text)
        canv.drawRightString(PAGE_W - doc.rightMargin, 30, f"Pagina {doc.page}")
        canv.restoreState()

    return draw


# --- Bloques del contenido --------------------------------------------------
def _styles():
    base = getSampleStyleSheet()
    return {
        "h1": ParagraphStyle("H1", parent=base["Heading1"], fontName="Helvetica-Bold", fontSize=17,
                             textColor=INK, spaceBefore=6, spaceAfter=2),
        "body": ParagraphStyle("Body", parent=base["BodyText"], fontName="Helvetica", fontSize=9.5,
                               leading=13.5, textColor=INK),
        "muted": ParagraphStyle("Muted", parent=base["BodyText"], fontName="Helvetica", fontSize=8.5,
                                leading=11.5, textColor=MUTED),
        "label": ParagraphStyle("Label", parent=base["BodyText"], fontName="Helvetica-Bold", fontSize=8.5,
                                leading=11, textColor=BRAND_PURPLE_INK),
        "mono": ParagraphStyle("Mono", parent=base["Code"], fontName="Courier", fontSize=8, leading=10.5,
                               textColor=INK, wordWrap="CJK", leftIndent=0, firstLineIndent=0),
        "card_num": ParagraphStyle("CardNum", fontName="Helvetica-Bold", fontSize=20, leading=23,
                                   alignment=TA_CENTER),
        "card_lbl": ParagraphStyle("CardLbl", fontName="Helvetica", fontSize=8, leading=10,
                                   alignment=TA_CENTER, textColor=MUTED),
        "finding_title": ParagraphStyle("FindingTitle", fontName="Helvetica-Bold", fontSize=11, leading=14,
                                        textColor=INK),
    }


def _section(title: str, width: float, st) -> list:
    return [Spacer(1, 0.25 * cm), Paragraph(_t(title), st["h1"]), GradientRule(width), Spacer(1, 0.2 * cm)]


def _severity_cards(report: ReportData, width: float, st) -> Table:
    cells = []
    for sev in _SEVERITY_ORDER:
        color = _SEVERITY_COLORS[sev]
        num_style = ParagraphStyle(f"n_{sev}", parent=st["card_num"], textColor=color)
        cells.append([Paragraph(str(report.severity_counts.get(sev, 0)), num_style),
                      Paragraph(_SEVERITY_LABELS[sev], st["card_lbl"])])
    table = Table([cells], colWidths=[width / 5] * 5)
    style = [("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("TOPPADDING", (0, 0), (-1, -1), 8),
             ("BOTTOMPADDING", (0, 0), (-1, -1), 8)]
    for i, sev in enumerate(_SEVERITY_ORDER):
        color = _SEVERITY_COLORS[sev]
        style += [("BACKGROUND", (i, 0), (i, 0), _tint(color, 0.12)),
                  ("LINEABOVE", (i, 0), (i, 0), 3, color)]
    table.setStyle(TableStyle(style))
    return table


def _severity_chart(report: ReportData, width: float) -> Drawing:
    height = 135
    drawing = Drawing(width, height)
    chart = HorizontalBarChart()
    chart.x, chart.y = 80, 12
    chart.width, chart.height = width - 110, height - 24
    values = [report.severity_counts.get(s, 0) for s in _SEVERITY_ORDER]
    chart.data = [values]
    chart.categoryAxis.categoryNames = [_SEVERITY_LABELS[s] for s in _SEVERITY_ORDER]
    chart.categoryAxis.reverseDirection = 1  # Critica arriba
    chart.categoryAxis.labels.fontName = "Helvetica"
    chart.categoryAxis.labels.fontSize = 8.5
    chart.categoryAxis.labels.fillColor = INK
    chart.categoryAxis.strokeColor = RULE
    top = max(values) or 1
    step = max(1, -(-top // 5))
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = step * (-(-top // step))
    chart.valueAxis.valueStep = step
    chart.valueAxis.labels.fontName = "Helvetica"
    chart.valueAxis.labels.fontSize = 8
    chart.valueAxis.labels.fillColor = MUTED
    chart.valueAxis.strokeColor = RULE
    chart.valueAxis.visibleGrid = 1
    chart.valueAxis.gridStrokeColor = RULE
    chart.barWidth = 12
    chart.bars.strokeColor = None
    for i, sev in enumerate(_SEVERITY_ORDER):
        chart.bars[(0, i)].fillColor = _SEVERITY_COLORS[sev]
    drawing.add(chart)
    return drawing


def _evidence_chunks(text: str, max_chars: int = 1400) -> list[str]:
    """Parte la evidencia en bloques chicos. Una celda de tabla NO se puede
    partir entre paginas: una evidencia larga en una sola celda hacia
    fallar todo el PDF (LayoutError). Con un bloque por fila, la ficha se
    parte entre filas como cualquier tabla."""
    chunks: list[str] = []
    current: list[str] = []
    size = 0
    for line in (text or "-").splitlines() or ["-"]:
        while len(line) > max_chars:  # una sola linea gigante (sin saltos)
            if current:
                chunks.append("\n".join(current))
                current, size = [], 0
            chunks.append(line[:max_chars])
            line = line[max_chars:]
        if size + len(line) > max_chars and current:
            chunks.append("\n".join(current))
            current, size = [], 0
        current.append(line)
        size += len(line) + 1
    if current:
        chunks.append("\n".join(current))
    return chunks


def _owasp_coverage_block(report: ReportData, width: float, st) -> list:
    """Tabla con las categorias del OWASP Top 10 que aparecieron en la
    auditoria y cuantos hallazgos cayo en cada una."""
    coverage = owasp_coverage([f.rule_id for f in report.findings])
    present = [(oid, OWASP_2021[oid], coverage.get(oid, 0)) for oid in OWASP_2021 if coverage.get(oid, 0) > 0]
    if not present:
        return []
    rows = [["Categoria OWASP Top 10 - 2021", "Hallazgos"]]
    for _oid, name, count in present:
        rows.append([Paragraph(_t(name), st["body"]), str(count)])
    table = Table(rows, colWidths=[width - 3.2 * cm, 3.2 * cm], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), BRAND_PURPLE_INK),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("ALIGN", (1, 0), (1, -1), "CENTER"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f6f4fc")]),
        ("BOX", (0, 0), (-1, -1), 0.5, RULE),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    return [Spacer(1, 0.4 * cm), Paragraph("Cobertura OWASP Top 10", st["label"]), Spacer(1, 0.12 * cm), table]


def _scaled_image(png_bytes: bytes, max_width: float, max_height: float = 11 * cm):
    """Imagen escalada para entrar en la ficha sin deformarse. Devuelve None
    si los bytes no son una imagen valida (no debe romper el informe)."""
    import io

    from reportlab.lib.utils import ImageReader
    from reportlab.platypus import Image as RLImage

    try:
        reader = ImageReader(io.BytesIO(png_bytes))
        iw, ih = reader.getSize()
        if iw <= 0 or ih <= 0:
            return None
        scale = min(max_width / iw, max_height / ih, 1.0)
        return RLImage(io.BytesIO(png_bytes), width=iw * scale, height=ih * scale)
    except Exception:
        return None


def _finding_card(f: ReportFinding, width: float, st) -> Table:
    color = _SEVERITY_COLORS.get(f.severity, colors.grey)
    badge = (
        f'<font color="{color.hexval().replace("0x", "#")}"><b>[{_t(_SEVERITY_LABELS.get(f.severity, f.severity).upper())}]'
        f"</b></font> {_t(f.title)}"
    )
    rows = [
        [Paragraph(badge, st["finding_title"])],
        [Paragraph(
            f"Confianza: {_t(f.confidence)} &nbsp;|&nbsp; Estado: {_t(f.status)} &nbsp;|&nbsp; "
            f"Motor: {_t(f.engine)} &nbsp;|&nbsp; Regla: {_t(f.rule_id)}", st["muted"])],
    ]
    classification = classify(f.rule_id)
    if classification is not None:
        rows.append([Paragraph(
            f"<b>{_t(classification.cwe_id)}</b> {_t(classification.cwe_name)} &nbsp;|&nbsp; "
            f"<b>{_t(classification.owasp_name)}</b>", st["muted"])])
    if getattr(f, "cvss_vector", ""):
        rows.append([Paragraph(
            f"<b>CVSS 3.1: {_t(f.cvss_score)} ({_t(f.cvss_severity)})</b> &nbsp;|&nbsp; "
            f"<font size=8>{_t(f.cvss_vector)}</font>", st["muted"])])
    rows += [
        [Paragraph(f"<b>{_t(f.method)}</b> {_t(f.url)}", st["mono"])],
        [Paragraph("Evidencia", st["label"])],
    ]
    evidence_first = len(rows)
    rows += [[Paragraph(_t(chunk), st["mono"])] for chunk in _evidence_chunks(f.evidence)]
    evidence_last = len(rows) - 1
    rows += [
        [Paragraph("Descripcion", st["label"])],
        [Paragraph(_t(f.description), st["body"])],
        [Paragraph("Recomendacion", st["label"])],
        [Paragraph(_t(f.recommendation), st["body"])],
    ]
    for png_bytes, caption in getattr(f, "evidence_images", []):
        image_flowable = _scaled_image(png_bytes, width - 30)
        if image_flowable is None:
            continue
        rows.append([Paragraph("Captura de evidencia", st["label"])])
        rows.append([image_flowable])
        if caption:
            rows.append([Paragraph(_t(caption), st["muted"])])

    if f.analyst_notes:
        rows += [[Paragraph("Notas del analista", st["label"])], [Paragraph(_t(f.analyst_notes), st["body"])]]

    # Una fila por bloque (no una sola celda gigante) para que una ficha
    # con mucha evidencia pueda partirse entre paginas.
    card = Table(rows, colWidths=[width - 14])
    card.setStyle(TableStyle([
        ("LINEBEFORE", (0, 0), (0, -1), 5, color),
        ("BACKGROUND", (0, 0), (-1, 0), _tint(color, 0.10)),
        ("BOX", (0, 0), (-1, -1), 0.5, RULE),
        ("LEFTPADDING", (0, 0), (-1, -1), 10), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("TOPPADDING", (0, 0), (-1, 0), 7), ("BOTTOMPADDING", (0, 0), (-1, 0), 7),
        # Recuadro gris de la evidencia (puede ocupar varias filas).
        ("BACKGROUND", (0, evidence_first), (-1, evidence_last), colors.HexColor("#f4f5fa")),
        ("TOPPADDING", (0, evidence_first), (-1, evidence_last), 1),
        ("BOTTOMPADDING", (0, evidence_first), (-1, evidence_last), 1),
    ]))
    return card


def write_pdf(report: ReportData, path: Path, branding: ReportBranding | None = None) -> Path:
    branding = branding or ReportBranding()
    st = _styles()
    doc = SimpleDocTemplate(
        str(path), pagesize=A4, title=f"Informe de seguridad - {report.project_name}",
        author=branding.firm_name or "VulnForgeTH", leftMargin=2 * cm, rightMargin=2 * cm,
        topMargin=2.3 * cm, bottomMargin=2 * cm,
    )
    width = doc.width
    story: list = [PageBreak()]  # la portada se dibuja entera en el lienzo de la pagina 1

    # Resumen ejecutivo
    story += _section("Resumen ejecutivo", width, st)
    risk = overall_risk(report)
    active = sum(1 for f in report.findings if f.status not in _EXCLUDED_FROM_RISK)
    risk_line = (
        f"Nivel de riesgo general: <b>{_SEVERITY_LABELS[risk].upper()}</b> (la severidad mas alta entre "
        f"los {active} hallazgos vigentes; no cuenta los marcados como falso positivo o ignorados)."
        if risk else "No hay hallazgos vigentes (o todos fueron descartados por el analista)."
    )
    story.append(Paragraph(risk_line, st["body"]))
    story.append(Paragraph(
        f"Transacciones HTTP analizadas: <b>{report.total_transactions_tested}</b> &nbsp;&nbsp; "
        f"Hallazgos totales: <b>{len(report.findings)}</b>", st["body"]))
    story.append(Spacer(1, 0.3 * cm))
    story.append(_severity_cards(report, width, st))
    story.append(Spacer(1, 0.35 * cm))
    if report.findings:
        story.append(_severity_chart(report, width))
        story += _owasp_coverage_block(report, width, st)

    # Alcance
    story += _section("Alcance autorizado", width, st)
    scope_rows = [["Tipo", "Host", "Ruta"]] + (
        [[_t(r.rule_type).upper(), Paragraph(_t(r.host_pattern), st["mono"]), Paragraph(_t(r.path_prefix), st["mono"])]
         for r in report.scope_rules] or [["(sin reglas)", "-", "-"]]
    )
    scope = Table(scope_rows, colWidths=[2.5 * cm, width - 7.5 * cm, 5 * cm], repeatRows=1)
    scope.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), BRAND_PURPLE_INK),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f6f4fc")]),
        ("BOX", (0, 0), (-1, -1), 0.5, RULE),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    story.append(scope)
    story.append(Spacer(1, 0.15 * cm))
    lab = "Si (se permitieron objetivos privados/loopback)" if report.allow_private_targets else "No"
    story.append(Paragraph(f"Modo laboratorio: {lab}", st["muted"]))

    # Metodologia
    story += _section("Metodologia", width, st)
    story.append(Paragraph(_t(report.methodology), st["body"]))

    # Hallazgos
    story.append(PageBreak())
    story += _section("Hallazgos", width, st)
    findings = sorted(report.findings, key=lambda f: _SEVERITY_RANK.get(f.severity, 99))
    if not findings:
        story.append(Paragraph("No se registraron hallazgos.", st["body"]))
    for f in findings:
        story.append(_finding_card(f, width, st))
        story.append(Spacer(1, 0.35 * cm))

    # Limitaciones
    story += _section("Limitaciones del analisis", width, st)
    story.append(Paragraph(_t(report.limitations), st["body"]))

    doc.build(story, onFirstPage=_cover_page(report, branding), onLaterPages=_content_page(report, branding))
    return path
