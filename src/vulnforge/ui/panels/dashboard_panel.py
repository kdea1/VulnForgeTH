"""Panel Dashboard: resumen del proyecto activo.

Antes eran 4 numeros sueltos sin estilo y mucho espacio vacio debajo.
Ahora: tarjetas con estilo real (QFrame#Card, ver theme.py), un grafico
de barras por severidad de los hallazgos (QtCharts - ya viene con
PySide6, no agrega ninguna dependencia nueva) y una lista de actividad
reciente, para que de un vistazo se vea el estado del proyecto sin
tener que entrar a cada panel.
"""
from __future__ import annotations

import json

from PySide6.QtCore import Qt
from PySide6.QtCharts import (
    QBarCategoryAxis,
    QBarSet,
    QChart,
    QChartView,
    QHorizontalStackedBarSeries,
    QLineSeries,
    QValueAxis,
)
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from vulnforge.core.project_manager import OpenProject
from vulnforge.ui.theme import BRAND_CYAN, BRAND_VIOLET, SEVERITY_COLORS

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"]
_SEVERITY_LABELS = {
    "critical": "Critica", "high": "Alta", "medium": "Media",
    "low": "Baja", "informational": "Informativa",
}


class StatCard(QFrame):
    """Una tarjeta real (borde, fondo, radio, barra de acento), no solo
    dos QLabel apilados. `accent` tinta la barra lateral y el numero.
    """

    def __init__(self, title: str, value: str = "0", accent: str = BRAND_VIOLET):
        super().__init__()
        self.setObjectName("Card")
        self.setMinimumHeight(86)

        outer = QHBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        bar = QFrame()
        bar.setObjectName("AccentBar")
        bar.setFixedWidth(4)
        bar.setStyleSheet(f"background-color: {accent};")
        outer.addWidget(bar)

        body = QVBoxLayout()
        body.setContentsMargins(14, 12, 14, 12)
        self.value_label = QLabel(value)
        self.value_label.setObjectName("CardValue")
        self.value_label.setStyleSheet(f"color: {accent};")
        title_label = QLabel(title)
        title_label.setObjectName("CardCaption")
        body.addWidget(self.value_label)
        body.addWidget(title_label)
        outer.addLayout(body, stretch=1)

    def set_value(self, value: str) -> None:
        self.value_label.setText(value)


class _SeverityChartCard(QFrame):
    """Barras horizontales con la cantidad de hallazgos por severidad.
    Vacio con mensaje claro en vez de un grafico raro cuando no hay
    hallazgos todavia (no se simula data: si no hay nada, se dice).
    """

    def __init__(self):
        super().__init__()
        self.setObjectName("Card")
        self.setMinimumHeight(220)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)

        caption = QLabel("Hallazgos por severidad")
        caption.setObjectName("CardCaption")
        caption.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
        layout.addWidget(caption)

        # Cuando no hay datos el grafico esta oculto y este mensaje se queda
        # con todo el espacio, pero alineado arriba: si no, Qt repartia el
        # alto entre el titulo y el mensaje y el titulo quedaba flotando a
        # mitad de la tarjeta.
        self.empty_label = QLabel("Sin hallazgos guardados todavia. Corre un escaneo para ver el desglose.")
        self.empty_label.setObjectName("CardCaption")
        self.empty_label.setWordWrap(True)
        self.empty_label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        layout.addWidget(self.empty_label, stretch=1)

        self.chart_view = QChartView()
        self.chart_view.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.chart_view.setStyleSheet("background: transparent;")
        self.chart_view.hide()
        layout.addWidget(self.chart_view, stretch=1)

    def set_counts(self, counts: dict[str, int]) -> None:
        total = sum(counts.values())
        if total == 0:
            self.empty_label.show()
            self.chart_view.hide()
            return
        self.empty_label.hide()
        self.chart_view.show()

        chart = QChart()
        chart.setBackgroundVisible(False)
        chart.legend().hide()

        # En barras horizontales la categoria 0 queda ABAJO: se cargan de
        # menor a mayor severidad para que "Critica" quede arriba.
        order = list(reversed(_SEVERITY_ORDER))
        categories = [_SEVERITY_LABELS[s] for s in order]

        # Un QBarSet por severidad (con valor solo en su propia fila) y
        # serie apilada: es la forma de que cada barra tenga el color de
        # SU severidad en vez de un solo color para todas.
        series = QHorizontalStackedBarSeries()
        for severity in order:
            bar_set = QBarSet(_SEVERITY_LABELS[severity])
            color = QColor(SEVERITY_COLORS[severity])
            bar_set.setColor(color)
            bar_set.setBorderColor(color)
            for other in order:
                bar_set.append(counts.get(severity, 0) if other == severity else 0)
            series.append(bar_set)
        series.setBarWidth(0.6)
        chart.addSeries(series)

        label_color = QColor("#a9adc1")
        grid_color = QColor("#20263c")

        axis_y = QBarCategoryAxis()
        axis_y.append(categories)
        axis_y.setLabelsColor(label_color)
        axis_y.setGridLineVisible(False)
        axis_y.setLinePenColor(grid_color)
        chart.addAxis(axis_y, Qt.AlignmentFlag.AlignLeft)
        series.attachAxis(axis_y)

        # Rango y cantidad de marcas elegidos para que cada marca caiga en
        # un entero (si no, "%d" repite valores: 0 0 1 1 2).
        max_count = max(counts.get(s, 0) for s in _SEVERITY_ORDER) or 1
        ticks = min(max_count, 5)
        step = -(-max_count // ticks)
        axis_x = QValueAxis()
        axis_x.setRange(0, step * ticks)
        axis_x.setTickCount(ticks + 1)
        axis_x.setLabelFormat("%d")
        axis_x.setLabelsColor(label_color)
        axis_x.setGridLineColor(grid_color)
        axis_x.setLinePenColor(grid_color)
        chart.addAxis(axis_x, Qt.AlignmentFlag.AlignBottom)
        series.attachAxis(axis_x)

        self.chart_view.setChart(chart)


class _TrendChartCard(QFrame):
    """Linea de tiempo con la cantidad de hallazgos por severidad en cada
    escaneo (uno por cada vez que se corre un escaneo pasivo o activo).
    A diferencia del comparador de informes (seccion 14, solo compara
    de a dos a la vez), esto muestra la evolucion completa."""

    def __init__(self):
        super().__init__()
        self.setObjectName("Card")
        self.setMinimumHeight(220)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)

        caption = QLabel("Tendencia entre escaneos")
        caption.setObjectName("CardCaption")
        caption.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
        layout.addWidget(caption)

        self.empty_label = QLabel(
            "Corre al menos 2 escaneos (pasivo o activo) para ver como cambia "
            "la cantidad de hallazgos por severidad entre uno y otro."
        )
        self.empty_label.setObjectName("CardCaption")
        self.empty_label.setWordWrap(True)
        self.empty_label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        layout.addWidget(self.empty_label, stretch=1)

        self.chart_view = QChartView()
        self.chart_view.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.chart_view.setStyleSheet("background: transparent;")
        self.chart_view.hide()
        layout.addWidget(self.chart_view, stretch=1)

    def set_snapshots(self, snapshots: list) -> None:
        if len(snapshots) < 2:
            self.empty_label.show()
            self.chart_view.hide()
            return
        self.empty_label.hide()
        self.chart_view.show()

        chart = QChart()
        chart.setBackgroundVisible(False)
        chart.legend().setVisible(True)
        chart.legend().setLabelColor(QColor("#a9adc1"))

        max_count = 1
        for severity in _SEVERITY_ORDER:
            series = QLineSeries()
            series.setName(_SEVERITY_LABELS[severity])
            color = QColor(SEVERITY_COLORS[severity])
            series.setColor(color)
            series.setPointsVisible(True)
            for i, snapshot in enumerate(snapshots):
                counts = json.loads(snapshot.severity_counts_json)
                value = counts.get(severity, 0)
                max_count = max(max_count, value)
                series.append(i, value)
            chart.addSeries(series)

        label_color = QColor("#a9adc1")
        grid_color = QColor("#20263c")

        axis_x = QValueAxis()
        axis_x.setRange(0, len(snapshots) - 1)
        axis_x.setTickCount(len(snapshots))
        axis_x.setLabelFormat("%d")
        axis_x.setTitleText("Escaneo #")
        axis_x.setLabelsColor(label_color)
        axis_x.setGridLineColor(grid_color)
        axis_x.setLinePenColor(grid_color)
        chart.addAxis(axis_x, Qt.AlignmentFlag.AlignBottom)

        ticks = min(max_count, 5)
        step = -(-max_count // ticks) if ticks else 1
        axis_y = QValueAxis()
        axis_y.setRange(0, step * ticks)
        axis_y.setTickCount(ticks + 1)
        axis_y.setLabelFormat("%d")
        axis_y.setLabelsColor(label_color)
        axis_y.setGridLineColor(grid_color)
        axis_y.setLinePenColor(grid_color)
        chart.addAxis(axis_y, Qt.AlignmentFlag.AlignLeft)

        for series in chart.series():
            series.attachAxis(axis_x)
            series.attachAxis(axis_y)

        self.chart_view.setChart(chart)


class _RecentActivityCard(QFrame):
    def __init__(self):
        super().__init__()
        self.setObjectName("Card")
        self.setMinimumHeight(220)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)

        caption = QLabel("Actividad reciente (HTTP History)")
        caption.setObjectName("CardCaption")
        layout.addWidget(caption)

        self.list_widget = QListWidget()
        self.list_widget.setObjectName("ActivityList")
        layout.addWidget(self.list_widget, stretch=1)

    def set_transactions(self, transactions: list) -> None:
        self.list_widget.clear()
        if not transactions:
            item = QListWidgetItem("Sin trafico registrado todavia.")
            item.setFlags(Qt.ItemFlag.NoItemFlags)
            self.list_widget.addItem(item)
            return
        for tx in transactions[:8]:
            status = str(tx.status_code) if tx.status_code else (tx.error or "ERR")
            label = f"{tx.method}  {tx.url}  ->  {status}"
            item = QListWidgetItem(label)
            if tx.error or (tx.status_code and tx.status_code >= 500):
                item.setForeground(QColor(SEVERITY_COLORS["critical"]))
            elif tx.status_code and tx.status_code >= 400:
                item.setForeground(QColor(SEVERITY_COLORS["medium"]))
            self.list_widget.addItem(item)


class _WelcomeCard(QFrame):
    """Se muestra mientras no hay proyecto abierto: en vez de un texto que
    manda a buscar otro panel, los dos botones para empezar."""

    def __init__(self, on_create, on_open):
        super().__init__()
        self.setObjectName("Card")
        row = QHBoxLayout(self)
        row.setContentsMargins(18, 14, 18, 14)
        texts = QVBoxLayout()
        title = QLabel("Empecemos")
        title.setObjectName("SectionTitle")
        body = QLabel(
            "Crea un proyecto con el asistente (nombre, objetivo autorizado y modo) "
            "o abre uno que ya tengas."
        )
        body.setObjectName("CardCaption")
        body.setWordWrap(True)
        texts.addWidget(title)
        texts.addWidget(body)
        row.addLayout(texts, stretch=1)
        create_btn = QPushButton("Crear proyecto")
        create_btn.clicked.connect(on_create)
        open_btn = QPushButton("Abrir uno existente")
        open_btn.setObjectName("SecondaryButton")
        open_btn.clicked.connect(on_open)
        row.addWidget(create_btn)
        row.addWidget(open_btn)


class DashboardPanel(QWidget):
    def __init__(self, parent: QWidget | None = None, on_create_project=None, on_open_project=None):
        super().__init__(parent)
        self.project: OpenProject | None = None

        layout = QVBoxLayout(self)
        title = QLabel("Dashboard")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        self.no_project_label = _WelcomeCard(
            on_create_project or (lambda: None), on_open_project or (lambda: None)
        )
        layout.addWidget(self.no_project_label)

        grid = QGridLayout()
        grid.setSpacing(12)
        self.card_requests = StatCard("Solicitudes registradas", accent=BRAND_CYAN)
        self.card_scope_rules = StatCard("Reglas de alcance", accent=BRAND_VIOLET)
        self.card_errors = StatCard("Solicitudes con error", accent="#c7303f")
        self.card_findings = StatCard("Hallazgos totales", accent="#e0c23f")
        grid.addWidget(self.card_requests, 0, 0)
        grid.addWidget(self.card_scope_rules, 0, 1)
        grid.addWidget(self.card_errors, 0, 2)
        grid.addWidget(self.card_findings, 0, 3)
        layout.addLayout(grid)

        row2 = QHBoxLayout()
        row2.setSpacing(12)
        self.severity_chart = _SeverityChartCard()
        self.recent_activity = _RecentActivityCard()
        row2.addWidget(self.severity_chart, stretch=1)
        row2.addWidget(self.recent_activity, stretch=1)
        layout.addLayout(row2, stretch=1)

        self.trend_chart = _TrendChartCard()
        layout.addWidget(self.trend_chart, stretch=1)

    def set_project(self, project: OpenProject | None) -> None:
        self.project = project
        self.refresh()

    def refresh(self) -> None:
        if self.project is None:
            self.no_project_label.show()
            self.card_requests.set_value("0")
            self.card_scope_rules.set_value("0")
            self.card_errors.set_value("0")
            self.card_findings.set_value("0")
            self.severity_chart.set_counts({})
            self.recent_activity.set_transactions([])
            self.trend_chart.set_snapshots([])
            return

        self.no_project_label.hide()
        transactions = self.project.list_transactions(limit=10_000)
        rules = self.project.list_scope_rules()
        findings = self.project.list_findings()

        self.card_requests.set_value(str(len(transactions)))
        self.card_scope_rules.set_value(str(len(rules)))
        errors = sum(1 for t in transactions if t.error)
        self.card_errors.set_value(str(errors))
        self.card_findings.set_value(str(len(findings)))

        counts: dict[str, int] = {}
        for f in findings:
            severity = f.severity.value if hasattr(f.severity, "value") else f.severity
            counts[severity] = counts.get(severity, 0) + 1
        self.severity_chart.set_counts(counts)
        self.recent_activity.set_transactions(transactions)
        self.trend_chart.set_snapshots(self.project.list_scan_snapshots())
