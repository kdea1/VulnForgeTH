"""Tema de marca de VulnForge: fondo azul noche + degradado cian -> violeta,
sin animaciones.

Identidad deliberadamente distinta a Burp Suite (naranja, fondo gris
claro, pestanas horizontales arriba): aqui la paleta de marca es
cian (#22d3ee) -> morado (#a855f7) sobre azul noche, con barra lateral,
tarjetas, pestanas tipo "pastilla" y scrollbars finas. El naranja queda
reservado solo para la severidad "alta" (significado, no marca).
"""

BRAND_CYAN = "#22d3ee"
BRAND_VIOLET = "#a855f7"

# Paleta de severidad compartida (Dashboard, Vulnerabilidades, graficos):
# un solo lugar para no tener el mismo hex repetido en cada panel.
SEVERITY_COLORS = {
    "critical": "#c7303f",
    "high": "#e0763f",
    "medium": "#e0c23f",
    "low": "#8a8fff",
    "informational": "#a9adc1",
}

DARK_STYLESHEET = """
QMainWindow, QWidget {
    background-color: #0f1220;
    color: #e4e6ec;
    font-family: 'Segoe UI', sans-serif;
    font-size: 13px;
}

/* --- Barra lateral de marca: mismo degradado que el logo (cian arriba,
   morado abajo), con una linea de degradado en el borde derecho --- */
QFrame#Sidebar {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 #071a22, stop:0.5 #0b0d1c, stop:1 #170b29);
    border-right: 2px solid;
    border-right-color: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 #22d3ee, stop:1 #a855f7);
}

QFrame#BrandHeader {
    background-color: transparent;
    border-bottom: 1px solid;
    border-bottom-color: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 rgba(34, 211, 238, 0.6), stop:1 rgba(168, 85, 247, 0.6));
}

QFrame#Sidebar QLabel, QFrame#BrandHeader QLabel {
    background: transparent;
}

QLabel#BrandWordmark {
    font-size: 19px;
    font-weight: 700;
    color: #ffffff;
}

QLabel#BrandTagline {
    font-size: 11px;
    color: #22d3ee;
}

QListWidget#SideNav {
    background-color: transparent;
    border: none;
    padding: 6px 0px;
    outline: none;
}

QListWidget#SideNav::item {
    padding: 6px 12px;
    border-radius: 8px;
    margin: 1px 10px;
    color: #a9adc1;
    border-left: 3px solid transparent;
}

QListWidget#SideNav::item:disabled {
    color: #4fb3c4;
    padding-top: 12px;
}

QListWidget#SideNav::item:hover:enabled {
    background-color: rgba(168, 85, 247, 0.12);
    color: #e4e6ec;
}

QListWidget#SideNav::item:selected {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 rgba(34, 211, 238, 0.32), stop:1 rgba(168, 85, 247, 0.28));
    border-left: 3px solid #22d3ee;
    color: #ffffff;
}

QLabel#ProjectBadge {
    margin: 12px;
    padding: 10px;
    border-radius: 8px;
    border: 1px dashed rgba(168, 85, 247, 0.5);
    color: #8b90a8;
    font-size: 11px;
}

QLabel#ProjectBadge[active="true"] {
    border: 1px solid;
    border-color: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #22d3ee, stop:1 #a855f7);
    color: #e4e6ec;
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:1,
        stop:0 rgba(34, 211, 238, 0.12), stop:1 rgba(168, 85, 247, 0.12));
}

/* --- Asistente de primer proyecto --- */
QDialog#Wizard {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #0b1a24, stop:0.6 #0f1220, stop:1 #170d29);
}

QDialog#Wizard QLabel {
    background: transparent;
}

QLabel#WizardTitle {
    font-size: 20px;
    font-weight: 800;
    color: #ffffff;
}

QLabel#WizardStep {
    padding: 5px 12px;
    border-radius: 11px;
    font-size: 12px;
    color: #6f7590;
    border: 1px solid #262d45;
}

QLabel#WizardStep[state="current"] {
    color: #ffffff;
    border: 1px solid #22d3ee;
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 rgba(34, 211, 238, 0.30), stop:1 rgba(168, 85, 247, 0.30));
}

QLabel#WizardStep[state="done"] {
    color: #22d3ee;
    border: 1px solid rgba(34, 211, 238, 0.45);
}

QLabel#WizardError {
    color: #f87171;
}

QLabel#WizardSummary {
    padding: 10px;
    border-radius: 8px;
    background-color: rgba(8, 10, 22, 0.55);
    color: #e4e6ec;
}

/* Botones secundarios (Cancelar / Atras): contorno en vez de relleno. */
QPushButton#SecondaryButton {
    background-color: transparent;
    border: 1px solid #3b4370;
    color: #c9cde0;
}

QPushButton#SecondaryButton:hover {
    border: 1px solid #22d3ee;
    color: #ffffff;
}

QLabel#ShortcutHint {
    color: #7a8099;
    font-size: 11px;
    padding: 6px 16px 0px 16px;
}

/* --- Paleta de comandos (Ctrl+K) --- */
QFrame#Palette {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #0d1a26, stop:1 #170d29);
    border: 1px solid;
    border-color: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #22d3ee, stop:1 #a855f7);
    border-radius: 14px;
}

QFrame#Palette QLabel {
    background: transparent;
}

QLineEdit#PaletteInput {
    font-size: 16px;
    padding: 10px 12px;
    border-radius: 9px;
    background-color: rgba(8, 10, 22, 0.7);
}

QListWidget#PaletteList {
    background: transparent;
    border: none;
    outline: none;
}

QListWidget#PaletteList::item {
    border-radius: 8px;
    padding: 2px 8px;
}

QListWidget#PaletteList::item:selected {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 rgba(34, 211, 238, 0.30), stop:1 rgba(168, 85, 247, 0.26));
}

QLabel#PaletteItem {
    font-size: 13px;
    padding-left: 6px;
}

QLabel#PaletteFooter {
    color: #6f7590;
    font-size: 11px;
    padding-top: 4px;
}

/* --- Titulos: cian, con una linea en el degradado del logo debajo --- */
QLabel#PageTitle {
    font-size: 24px;
    font-weight: 800;
    /* Qt no aplica degradados al texto de un QLabel (usa solo el color
       final), asi que el texto va en cian solido y el degradado
       cian -> morado va en la linea de abajo. */
    color: #22d3ee;
    padding: 4px 0px 8px 0px;
    border-bottom: 2px solid;
    border-bottom-color: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #22d3ee, stop:0.5 #a855f7, stop:1 rgba(168, 85, 247, 0));
}

QLabel#SectionTitle {
    font-size: 13px;
    font-weight: 700;
    color: #22d3ee;
}

/* --- Botones: degradado cian -> morado, el mismo del logo --- */
QPushButton {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #0891b2, stop:1 #9333ea);
    color: #ffffff;
    border: none;
    border-radius: 7px;
    padding: 7px 16px;
    font-weight: 600;
}

QPushButton:hover {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #22d3ee, stop:1 #a855f7);
}

QPushButton:pressed {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #0e7490, stop:1 #7e22ce);
}

QPushButton:disabled {
    background-color: #20253a;
    color: #5c6380;
}

QPushButton#DangerButton {
    background-color: #c7303f;
}

QPushButton#AboutButton {
    padding: 0px;
    border-radius: 13px;
    font-weight: 700;
    font-size: 13px;
}

QPushButton#DangerButton:hover {
    background-color: #e0364a;
}

/* --- Campos --- */
QLineEdit, QTextEdit, QPlainTextEdit, QComboBox, QSpinBox, QDoubleSpinBox {
    background-color: #141a2c;
    border: 1px solid #262d45;
    border-radius: 6px;
    padding: 5px;
    color: #e4e6ec;
    selection-background-color: #9333ea;
}

QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QComboBox:focus,
QSpinBox:focus, QDoubleSpinBox:focus {
    border: 1px solid #22d3ee;
}

QTextEdit, QPlainTextEdit {
    font-family: 'Consolas', 'Courier New', monospace;
}

QCheckBox {
    background: transparent;
    spacing: 7px;
}

/* Casilla dibujada explicitamente: sin esto, sobre el fondo oscuro la
   casilla nativa casi no se ve y no se distingue marcado/desmarcado. */
QCheckBox::indicator {
    width: 15px;
    height: 15px;
    border: 1px solid #4a3a6e;
    border-radius: 4px;
    background-color: #141a2c;
}

QCheckBox::indicator:hover {
    border: 1px solid #22d3ee;
}

QCheckBox::indicator:checked {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #22d3ee, stop:1 #a855f7);
    border: 1px solid #22d3ee;
}

QCheckBox::indicator:disabled {
    background-color: #1a1f33;
    border: 1px solid #262d45;
}

/* --- Tablas y arboles --- */
QTableWidget, QTreeWidget {
    background-color: #121729;
    alternate-background-color: #151b2f;
    gridline-color: #20263c;
    border: 1px solid #20263c;
    border-radius: 6px;
    selection-background-color: #5b2186;
}

QHeaderView::section {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 rgba(34, 211, 238, 0.10), stop:1 rgba(168, 85, 247, 0.10));
    color: #c9cde0;
    padding: 6px;
    border: none;
    border-bottom: 1px solid;
    border-bottom-color: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 rgba(34, 211, 238, 0.55), stop:1 rgba(168, 85, 247, 0.55));
    font-weight: 600;
}

/* --- Pestanas tipo "pastilla" (no las pestanas planas clasicas) --- */
QTabWidget::pane {
    border: 1px solid #20263c;
    border-radius: 8px;
    top: -1px;
}

QTabBar::tab {
    background-color: transparent;
    color: #8b90a8;
    padding: 7px 16px;
    margin-right: 4px;
    border-top-left-radius: 8px;
    border-top-right-radius: 8px;
    border-bottom: 2px solid transparent;
}

QTabBar::tab:hover {
    color: #e4e6ec;
    background-color: rgba(168, 85, 247, 0.12);
}

QTabBar::tab:selected {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 rgba(34, 211, 238, 0.22), stop:1 rgba(168, 85, 247, 0.22));
    color: #ffffff;
    border-bottom: 2px solid #22d3ee;
}

/* --- Scrollbars finas --- */
QScrollBar:vertical {
    background: transparent;
    width: 10px;
    margin: 2px;
}

QScrollBar:horizontal {
    background: transparent;
    height: 10px;
    margin: 2px;
}

QScrollBar::handle:vertical {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #0e7490, stop:1 #6b21a8);
    border-radius: 4px;
    min-height: 24px;
}

QScrollBar::handle:horizontal {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #0e7490, stop:1 #6b21a8);
    border-radius: 4px;
    min-width: 24px;
}

QScrollBar::handle:hover {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #22d3ee, stop:1 #a855f7);
}

QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page {
    background: none;
    width: 0px;
    height: 0px;
}

QSplitter::handle {
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(34, 211, 238, 0.35), stop:1 rgba(168, 85, 247, 0.35));
}

QStatusBar {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #052a33, stop:0.5 #0b0d1c, stop:1 #24093d);
    color: #e4e6ec;
    border-top: 1px solid;
    border-top-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #22d3ee, stop:1 #a855f7);
}

/* --- Tarjetas: fondo con un tinte cian -> morado y borde en degradado --- */
QFrame#Card {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:1,
        stop:0 #10202e, stop:0.5 #141a2c, stop:1 #1b1430);
    border: 1px solid;
    border-color: qlineargradient(x1:0, y1:0, x2:1, y2:1,
        stop:0 rgba(34, 211, 238, 0.45), stop:1 rgba(168, 85, 247, 0.45));
    border-radius: 12px;
}

QFrame#Card:hover {
    border-color: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #22d3ee, stop:1 #a855f7);
}

QFrame#Card QLabel, QFrame#Card QCheckBox {
    background: transparent;
}

/* Las cajas de texto/tablas dentro de una tarjeta llevan un fondo
   semitransparente para que se vea el tinte de la tarjeta detras. */
QFrame#Card QLineEdit, QFrame#Card QPlainTextEdit, QFrame#Card QTextEdit,
QFrame#Card QTableWidget, QFrame#Card QTreeWidget, QFrame#Card QListWidget {
    background-color: rgba(8, 10, 22, 0.55);
}

QLabel#CardCaption {
    color: #a9adc1;
    font-size: 12px;
}

QLabel#CardValue {
    font-size: 28px;
    font-weight: 700;
}

QFrame#AccentBar {
    border-radius: 2px;
}

QListWidget#ActivityList {
    background-color: transparent;
    border: none;
}

QListWidget#ActivityList::item {
    padding: 6px 4px;
    border-bottom: 1px solid #1f2640;
}
"""
