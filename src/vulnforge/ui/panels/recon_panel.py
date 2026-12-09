"""Panel Recon: TLS Analyzer, Client-Side Intelligence (secretos en JS,
sinks peligrosos, librerias vulnerables), y consultas DNS sobre un
dominio ya autorizado (seccion 15/16/17).
"""
from __future__ import annotations

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from vulnforge.core.dnsrecon.resolver import DnsLookupResult, resolve_domain
from vulnforge.core.dnsrecon.takeover import SubdomainTakeoverResult, check_subdomain_takeover
from vulnforge.core.exposure.sensitive_files import check_sensitive_files
from vulnforge.ui.dialogs.collaborator_dialog import CollaboratorDialog
from vulnforge.core.models import ConfidenceLevel, Severity
from vulnforge.core.project_manager import OpenProject
from vulnforge.core.scanner.finding import Finding
from vulnforge.core.tls.analyzer import TlsCertificateInfo, build_tls_findings, inspect_tls_certificate
from vulnforge.ui.widgets.cards import make_card as _card
from vulnforge.ui.widgets.kv_table import make_kv_table as _kv_table
from vulnforge.ui.widgets.kv_table import set_kv_rows as _set_kv_rows


class _TlsWorker(QThread):
    finished_ok = Signal(object)
    finished_error = Signal(str)

    def __init__(self, project: OpenProject, host: str, port: int, parent=None):
        super().__init__(parent)
        self.project = project
        self.host = host
        self.port = port

    def run(self) -> None:
        try:
            info = inspect_tls_certificate(self.host, self.port, self.project.scope_manager())
            self.finished_ok.emit(info)
        except Exception as exc:  # pragma: no cover
            self.finished_error.emit(str(exc))


class _DnsWorker(QThread):
    finished_ok = Signal(object)
    finished_error = Signal(str)

    def __init__(self, project: OpenProject, domain: str, parent=None):
        super().__init__(parent)
        self.project = project
        self.domain = domain

    def run(self) -> None:
        try:
            result = resolve_domain(self.domain, self.project.scope_manager())
            self.finished_ok.emit(result)
        except Exception as exc:  # pragma: no cover
            self.finished_error.emit(str(exc))


class _TakeoverWorker(QThread):
    finished_ok = Signal(object)
    finished_error = Signal(str)

    def __init__(self, project: OpenProject, domain: str, parent=None):
        super().__init__(parent)
        self.project = project
        self.domain = domain

    def run(self) -> None:
        try:
            result = check_subdomain_takeover(self.domain, self.project.scope_manager())
            self.finished_ok.emit(result)
        except Exception as exc:  # pragma: no cover
            self.finished_error.emit(str(exc))


class _SensitiveFilesWorker(QThread):
    finished_ok = Signal(list)
    finished_error = Signal(str)

    def __init__(self, project: OpenProject, base_url: str, parent=None):
        super().__init__(parent)
        self.project = project
        self.base_url = base_url

    def run(self) -> None:
        try:
            findings = check_sensitive_files(self.base_url, self.project.scope_manager())
            self.finished_ok.emit(findings)
        except Exception as exc:  # pragma: no cover
            self.finished_error.emit(str(exc))


class _CveWorker(QThread):
    """Corre en un hilo aparte porque consulta la API publica del NVD
    por cada tecnologia unica detectada (red real, puede tardar varios
    segundos si hay muchas tecnologias distintas por el limite de tasa).
    """

    finished_ok = Signal(int, list)
    finished_error = Signal(str)

    def __init__(self, project: OpenProject, parent=None):
        super().__init__(parent)
        self.project = project

    def run(self) -> None:
        try:
            total, errors = self.project.scan_history_for_cve_correlation()
            self.finished_ok.emit(total, errors)
        except Exception as exc:  # pragma: no cover
            self.finished_error.emit(str(exc))


class ReconPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.project: OpenProject | None = None
        self._tls_worker: _TlsWorker | None = None
        self._dns_worker: _DnsWorker | None = None
        self._takeover_worker: _TakeoverWorker | None = None
        self._sensitive_files_worker: _SensitiveFilesWorker | None = None
        self._collaborator_dialog: CollaboratorDialog | None = None
        self._cve_worker: _CveWorker | None = None

        outer_layout = QVBoxLayout(self)
        outer_layout.setContentsMargins(0, 0, 0, 0)
        # Muchas tarjetas apiladas (TLS, JS, DNS, takeover, archivos
        # sensibles, Collaborator, CVE); sin scroll se comprimen todas
        # para entrar en la ventana, igual que le paso al Proxy antes.
        scroll_area = QScrollArea()
        scroll_area.setWidgetResizable(True)
        scroll_area.setFrameShape(QFrame.Shape.NoFrame)
        scroll_content = QWidget()
        layout = QVBoxLayout(scroll_content)
        scroll_area.setWidget(scroll_content)
        outer_layout.addWidget(scroll_area)

        title = QLabel("Recon: TLS / JS / DNS")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        self.no_project_label = QLabel("Abre un proyecto para usar estos analizadores.")
        self.no_project_label.setStyleSheet("color: #a9adc1; padding: 6px;")
        layout.addWidget(self.no_project_label)

        # --- TLS Analyzer ---
        tls_card, tls_layout = _card("TLS Analyzer")
        tls_row = QHBoxLayout()
        self.tls_host_input = QLineEdit()
        self.tls_host_input.setPlaceholderText("objetivo-autorizado.test")
        self.tls_port_input = QSpinBox()
        self.tls_port_input.setRange(1, 65535)
        self.tls_port_input.setValue(443)
        self.tls_btn = QPushButton("Inspeccionar certificado")
        self.tls_btn.clicked.connect(self._run_tls)
        tls_row.addWidget(self.tls_host_input, stretch=1)
        tls_row.addWidget(self.tls_port_input)
        tls_row.addWidget(self.tls_btn)
        tls_layout.addLayout(tls_row)
        self.tls_status_label = QLabel("")
        self.tls_status_label.setObjectName("CardCaption")
        tls_layout.addWidget(self.tls_status_label)
        self.tls_table = _kv_table()
        self.tls_table.setMaximumHeight(220)
        tls_layout.addWidget(self.tls_table)
        layout.addWidget(tls_card)

        # --- JS secrets ---
        js_card, js_layout = _card(
            "Client-Side Intelligence (secretos expuestos, sinks peligrosos, librerias vulnerables)"
        )
        js_row = QHBoxLayout()
        self.js_scan_btn = QPushButton("Escanear HTTP History (archivos .js)")
        self.js_scan_btn.clicked.connect(self._run_js_scan)
        js_row.addWidget(self.js_scan_btn)
        js_row.addStretch(1)
        js_layout.addLayout(js_row)
        self.js_status_label = QLabel("")
        self.js_status_label.setObjectName("CardCaption")
        js_layout.addWidget(self.js_status_label)
        layout.addWidget(js_card)

        # --- DNS ---
        dns_card, dns_layout = _card("DNS & Assets")
        dns_row = QHBoxLayout()
        self.dns_domain_input = QLineEdit()
        self.dns_domain_input.setPlaceholderText("objetivo-autorizado.test")
        self.dns_btn = QPushButton("Consultar DNS")
        self.dns_btn.clicked.connect(self._run_dns)
        dns_row.addWidget(self.dns_domain_input, stretch=1)
        dns_row.addWidget(self.dns_btn)
        dns_layout.addLayout(dns_row)
        self.dns_status_label = QLabel("")
        self.dns_status_label.setObjectName("CardCaption")
        dns_layout.addWidget(self.dns_status_label)
        self.dns_table = _kv_table()
        self.dns_table.setHorizontalHeaderLabels(["Tipo de registro", "Valores"])
        dns_layout.addWidget(self.dns_table, stretch=1)
        layout.addWidget(dns_card, stretch=1)

        # --- Subdomain Takeover ---
        takeover_card, takeover_layout = _card(
            "Subdomain Takeover (CNAME hacia un recurso externo desprovisionado)"
        )
        takeover_row = QHBoxLayout()
        takeover_hint = QLabel("Usa el mismo dominio del campo de DNS de arriba.")
        takeover_hint.setObjectName("CardCaption")
        self.takeover_btn = QPushButton("Verificar subdomain takeover")
        self.takeover_btn.clicked.connect(self._run_takeover_check)
        takeover_row.addWidget(takeover_hint, stretch=1)
        takeover_row.addWidget(self.takeover_btn)
        takeover_layout.addLayout(takeover_row)
        self.takeover_status_label = QLabel("")
        self.takeover_status_label.setObjectName("CardCaption")
        self.takeover_status_label.setWordWrap(True)
        takeover_layout.addWidget(self.takeover_status_label)
        layout.addWidget(takeover_card)

        # --- Archivos sensibles expuestos ---
        sensitive_card, sensitive_layout = _card(
            "Archivos sensibles expuestos (.git, .env, backups, claves privadas...)"
        )
        sensitive_row = QHBoxLayout()
        self.sensitive_url_input = QLineEdit()
        self.sensitive_url_input.setPlaceholderText("https://objetivo-autorizado.test")
        self.sensitive_files_btn = QPushButton("Buscar archivos sensibles")
        self.sensitive_files_btn.setToolTip(
            "Prueba un conjunto fijo de rutas conocidas (.git/HEAD, .env, backups, claves SSH, etc.) "
            "en la raiz del host. Compara cada una contra una ruta de control inexistente para "
            "descartar apps que responden 200 a cualquier ruta (fallback tipo SPA)."
        )
        self.sensitive_files_btn.clicked.connect(self._run_sensitive_files_check)
        sensitive_row.addWidget(self.sensitive_url_input, stretch=1)
        sensitive_row.addWidget(self.sensitive_files_btn)
        sensitive_layout.addLayout(sensitive_row)
        self.sensitive_status_label = QLabel("")
        self.sensitive_status_label.setObjectName("CardCaption")
        self.sensitive_status_label.setWordWrap(True)
        sensitive_layout.addWidget(self.sensitive_status_label)
        layout.addWidget(sensitive_card)

        # --- Collaborator local (OOB) ---
        collab_card, collab_layout = _card("Collaborator local (confirmar SSRF/XXE ciego fuera de banda)")
        collab_row = QHBoxLayout()
        collab_hint = QLabel(
            "Servidor DNS+HTTP propio para pegar un payload en Repeater/Intruder/donde sea. "
            "Local, no publico - ver el dialogo para la limitacion de alcance."
        )
        collab_hint.setObjectName("CardCaption")
        collab_hint.setWordWrap(True)
        self.open_collaborator_btn = QPushButton("Abrir Collaborator local")
        self.open_collaborator_btn.clicked.connect(self._open_collaborator_dialog)
        collab_row.addWidget(collab_hint, stretch=1)
        collab_row.addWidget(self.open_collaborator_btn)
        collab_layout.addLayout(collab_row)
        layout.addWidget(collab_card)

        # --- Correlacion CVE ---
        cve_card, cve_layout = _card("Correlacion con CVEs conocidos (NVD)")
        cve_row = QHBoxLayout()
        self.cve_btn = QPushButton("Correlacionar banners del historial con CVEs")
        self.cve_btn.setToolTip(
            "Busca encabezados Server/X-Powered-By con version (ej. "
            "'Apache/2.4.49') en todo el HTTP History y los consulta contra "
            "la base publica del NVD. Solo se envia el nombre+version del "
            "producto, nunca el host del objetivo. Confianza siempre "
            "'potential': el banner no prueba que el CVE realmente aplique."
        )
        self.cve_btn.clicked.connect(self._run_cve_correlation)
        cve_row.addWidget(self.cve_btn)
        cve_row.addStretch(1)
        cve_layout.addLayout(cve_row)
        self.cve_status_label = QLabel("")
        self.cve_status_label.setObjectName("CardCaption")
        cve_layout.addWidget(self.cve_status_label)
        layout.addWidget(cve_card)

        self._update_enabled_state()

    # ------------------------------------------------------------------
    def set_project(self, project: OpenProject | None) -> None:
        self.project = project
        self._update_enabled_state()

    def _update_enabled_state(self) -> None:
        enabled = self.project is not None
        self.tls_btn.setEnabled(enabled)
        self.js_scan_btn.setEnabled(enabled)
        self.dns_btn.setEnabled(enabled)
        self.takeover_btn.setEnabled(enabled)
        self.sensitive_files_btn.setEnabled(enabled)
        self.cve_btn.setEnabled(enabled)
        self.no_project_label.setVisible(not enabled)

    # --- TLS -----------------------------------------------------------
    def _run_tls(self) -> None:
        if self.project is None:
            return
        host = self.tls_host_input.text().strip()
        if not host:
            QMessageBox.warning(self, "Host requerido", "Ingresa el host a inspeccionar.")
            return
        self.tls_btn.setEnabled(False)
        self.tls_status_label.setText("Conectando...")
        self.tls_table.setRowCount(0)
        self._tls_worker = _TlsWorker(self.project, host, self.tls_port_input.value())
        self._tls_worker.finished_ok.connect(self._on_tls_done)
        self._tls_worker.finished_error.connect(self._on_tls_error)
        self._tls_worker.start()

    def _on_tls_done(self, info: TlsCertificateInfo) -> None:
        self.tls_btn.setEnabled(True)
        if info.error:
            self.tls_status_label.setText(f"Error: {info.error}")
            self.tls_table.setRowCount(0)
            return

        findings = build_tls_findings(info)
        if self.project is not None:
            for finding in findings:
                self.project.record_standalone_finding(finding)

        trust_color = "#4caf50" if info.trusted else "#c7303f"
        expiry_color = "#c7303f" if (info.days_until_expiry or 0) < 15 else (
            "#e0c23f" if (info.days_until_expiry or 0) < 30 else None
        )
        _set_kv_rows(self.tls_table, [
            ("Sujeto", info.subject_cn or "-", None),
            ("Emisor", info.issuer_cn or "-", None),
            ("SAN", ", ".join(info.san_names) or "(ninguno)", None),
            ("Valido desde", str(info.not_before), None),
            ("Valido hasta", str(info.not_after), None),
            ("Dias restantes", str(info.days_until_expiry), expiry_color),
            (
                "De confianza (cadena estandar)",
                f"{info.trusted}" + (f"  ({info.verification_error})" if info.verification_error else ""),
                trust_color,
            ),
            ("Autofirmado", str(info.is_self_signed), "#e0c23f" if info.is_self_signed else None),
            ("Protocolo negociado", info.protocol_version or "-", None),
            ("Cifrado", info.cipher_name or "-", None),
        ])
        self.tls_status_label.setText(f"Hallazgos guardados en Vulnerabilidades: {len(findings)}")

    def _on_tls_error(self, message: str) -> None:
        self.tls_btn.setEnabled(True)
        self.tls_status_label.setText(f"Error: {message}")
        self.tls_table.setRowCount(0)

    # --- JS --------------------------------------------------------------
    def _run_js_scan(self) -> None:
        if self.project is None:
            return
        total = self.project.scan_history_for_js_secrets()
        self.js_status_label.setText(f"Escaneo completo: {total} hallazgo(s) guardado(s).")

    # --- DNS -----------------------------------------------------------
    def _run_dns(self) -> None:
        if self.project is None:
            return
        domain = self.dns_domain_input.text().strip()
        if not domain:
            QMessageBox.warning(self, "Dominio requerido", "Ingresa un dominio.")
            return
        self.dns_btn.setEnabled(False)
        self.dns_status_label.setText("Consultando...")
        self.dns_table.setRowCount(0)
        self._dns_worker = _DnsWorker(self.project, domain)
        self._dns_worker.finished_ok.connect(self._on_dns_done)
        self._dns_worker.finished_error.connect(self._on_dns_error)
        self._dns_worker.start()

    def _on_dns_done(self, result: DnsLookupResult) -> None:
        self.dns_btn.setEnabled(True)
        if result.blocked_reason:
            self.dns_status_label.setText(result.blocked_reason)
            self.dns_table.setRowCount(0)
            return
        self.dns_status_label.setText(f"Resultados DNS para {result.domain}:")
        rows = [
            (record_type, ", ".join(values) if values else "(sin registros)", None)
            for record_type, values in result.records.items()
        ]
        rows += [(record_type, f"ERROR - {error}", "#c7303f") for record_type, error in result.errors.items()]
        _set_kv_rows(self.dns_table, rows)

    def _on_dns_error(self, message: str) -> None:
        self.dns_btn.setEnabled(True)
        self.dns_status_label.setText(f"Error: {message}")
        self.dns_table.setRowCount(0)

    # --- Subdomain Takeover ---------------------------------------------
    def _run_takeover_check(self) -> None:
        if self.project is None:
            return
        domain = self.dns_domain_input.text().strip()
        if not domain:
            QMessageBox.warning(self, "Dominio requerido", "Ingresa un dominio (campo de DNS de arriba).")
            return
        self.takeover_btn.setEnabled(False)
        self.takeover_status_label.setText("Verificando...")
        self._takeover_worker = _TakeoverWorker(self.project, domain)
        self._takeover_worker.finished_ok.connect(self._on_takeover_done)
        self._takeover_worker.finished_error.connect(self._on_takeover_error)
        self._takeover_worker.start()

    def _on_takeover_done(self, result: SubdomainTakeoverResult) -> None:
        self.takeover_btn.setEnabled(True)
        self.takeover_status_label.setText(result.note)
        if result.candidate is not None and self.project is not None:
            finding = Finding(
                rule_id="subdomain-takeover-candidate",
                title=f"Posible subdomain takeover via {result.candidate.provider}",
                category="subdomain_takeover", severity=Severity.CRITICAL.value,
                confidence=ConfidenceLevel.HIGH_CONFIDENCE.value,
                url=f"http://{result.domain}/", method="GET", evidence=result.note,
                description=(
                    f"El CNAME de {result.domain} apunta a {result.candidate.cname} "
                    f"({result.candidate.provider}), un recurso que parece desprovisionado o nunca "
                    "reclamado (huella de texto conocida en la respuesta HTTP)."
                ),
                recommendation=(
                    "Eliminar el registro CNAME si el recurso ya no se usa, o reclamarlo de nuevo en "
                    f"{result.candidate.provider} antes de que alguien mas lo haga."
                ),
                engine="dns",
            )
            self.project.record_standalone_finding(finding)
            self.takeover_status_label.setText(result.note + " (hallazgo guardado en Vulnerabilidades)")

    def _on_takeover_error(self, message: str) -> None:
        self.takeover_btn.setEnabled(True)
        self.takeover_status_label.setText(f"Error: {message}")

    # --- Archivos sensibles expuestos ------------------------------------
    def _run_sensitive_files_check(self) -> None:
        if self.project is None:
            return
        base_url = self.sensitive_url_input.text().strip()
        if not base_url:
            QMessageBox.warning(self, "URL requerida", "Ingresa la URL base del objetivo (ej. https://objetivo.test).")
            return
        self.sensitive_files_btn.setEnabled(False)
        self.sensitive_status_label.setText("Probando rutas conocidas...")
        self._sensitive_files_worker = _SensitiveFilesWorker(self.project, base_url)
        self._sensitive_files_worker.finished_ok.connect(self._on_sensitive_files_done)
        self._sensitive_files_worker.finished_error.connect(self._on_sensitive_files_error)
        self._sensitive_files_worker.start()

    def _on_sensitive_files_done(self, findings: list) -> None:
        self.sensitive_files_btn.setEnabled(True)
        if self.project is not None:
            for finding in findings:
                self.project.record_standalone_finding(finding)
        if findings:
            self.sensitive_status_label.setText(
                f"{len(findings)} archivo(s) sensible(s) expuesto(s) encontrado(s) y guardado(s) en "
                "Vulnerabilidades: " + ", ".join(f.title for f in findings)
            )
        else:
            self.sensitive_status_label.setText("Ninguna de las rutas conocidas esta expuesta.")

    def _on_sensitive_files_error(self, message: str) -> None:
        self.sensitive_files_btn.setEnabled(True)
        self.sensitive_status_label.setText(f"Error: {message}")

    # --- Collaborator local -----------------------------------------------
    def _open_collaborator_dialog(self) -> None:
        if self._collaborator_dialog is None:
            self._collaborator_dialog = CollaboratorDialog(self)
        self._collaborator_dialog.show()
        self._collaborator_dialog.raise_()
        self._collaborator_dialog.activateWindow()

    # --- Correlacion CVE -------------------------------------------------
    def _run_cve_correlation(self) -> None:
        if self.project is None:
            return
        self.cve_btn.setEnabled(False)
        self.cve_status_label.setText("Consultando NVD por cada tecnologia detectada...")
        self._cve_worker = _CveWorker(self.project)
        self._cve_worker.finished_ok.connect(self._on_cve_done)
        self._cve_worker.finished_error.connect(self._on_cve_error)
        self._cve_worker.start()

    def _on_cve_done(self, total: int, errors: list) -> None:
        self.cve_btn.setEnabled(True)
        text = f"Listo: {total} hallazgo(s) de CVE guardado(s) en Vulnerabilidades."
        if errors:
            text += f" {len(errors)} consulta(s) a NVD fallaron (se omitieron, no afectan al resto)."
        self.cve_status_label.setText(text)

    def _on_cve_error(self, message: str) -> None:
        self.cve_btn.setEnabled(True)
        self.cve_status_label.setText("")
        QMessageBox.warning(self, "Error en la correlacion CVE", message)
