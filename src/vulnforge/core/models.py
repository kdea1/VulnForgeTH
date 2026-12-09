"""ORM models (SQLAlchemy 2.0 style) for VulnForgeTH.

Fase 1 cubre: Project, ScopeRule, HttpTransaction.
Los modulos posteriores (findings, evidencia, escaneos) ampliaran este
archivo sin romper los modelos existentes.
"""
from __future__ import annotations

import datetime as _dt
import enum

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


def _utcnow() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


class ScopeRuleType(str, enum.Enum):
    ALLOW = "allow"
    DENY = "deny"


class Project(Base):
    """Un proyecto de auditoria: agrupa alcance, historial y resultados."""

    __tablename__ = "projects"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[_dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )
    # Cuando allow_private_targets es True el proyecto se marca explicitamente
    # como laboratorio local y se permite apuntar a loopback/redes privadas.
    allow_private_targets: Mapped[bool] = mapped_column(Boolean, default=False)

    scope_rules: Mapped[list["ScopeRule"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )
    transactions: Mapped[list["HttpTransaction"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )
    intercept_rules: Mapped[list["ProxyInterceptRule"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )
    match_replace_rules: Mapped[list["MatchReplaceRule"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )
    crawled_pages: Mapped[list["CrawledPage"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )
    api_specs: Mapped[list["ApiSpec"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )
    auth_profiles: Mapped[list["AuthProfile"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )
    custom_rules: Mapped[list["CustomRule"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )
    websocket_messages: Mapped[list["WebSocketMessage"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )


class ScopeRule(Base):
    """Regla de alcance: patron de host/ruta permitido o denegado.

    El patron soporta comodines simples ("*") al estilo glob sobre el host
    y, opcionalmente, un prefijo de ruta. La evaluacion la hace
    core.scope_manager.ScopeManager, nunca el motor HTTP directamente.
    """

    __tablename__ = "scope_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), nullable=False)
    rule_type: Mapped[ScopeRuleType] = mapped_column(
        Enum(ScopeRuleType), default=ScopeRuleType.ALLOW
    )
    host_pattern: Mapped[str] = mapped_column(String(255), nullable=False)
    path_prefix: Mapped[str] = mapped_column(String(255), default="")
    note: Mapped[str] = mapped_column(String(500), default="")

    project: Mapped[Project] = relationship(back_populates="scope_rules")


class HttpTransaction(Base):
    """Una solicitud HTTP con su respuesta, tal como la vera el historial."""

    __tablename__ = "http_transactions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), nullable=False)

    method: Mapped[str] = mapped_column(String(16), nullable=False)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    request_headers: Mapped[dict] = mapped_column(JSON, default=dict)
    request_body: Mapped[str] = mapped_column(Text, default="")

    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    response_headers: Mapped[dict] = mapped_column(JSON, default=dict)
    response_body: Mapped[str] = mapped_column(Text, default="")
    response_size: Mapped[int] = mapped_column(Integer, default=0)
    duration_ms: Mapped[float] = mapped_column(Integer, default=0)

    error: Mapped[str] = mapped_column(Text, default="")
    source: Mapped[str] = mapped_column(String(32), default="manual")  # manual|repeater|proxy|crawler
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    project: Mapped[Project] = relationship(back_populates="transactions")


class InterceptRuleAction(str, enum.Enum):
    INTERCEPT = "intercept"
    IGNORE = "ignore"


class ProxyInterceptRule(Base):
    """Regla que decide si el proxy debe pausar (intercept) o dejar pasar
    (ignore) una solicitud que coincide con host/metodo/ruta.

    Evaluacion (ver core.proxy.interception.InterceptionController):
    1. Si ninguna regla coincide y el interruptor maestro esta activo -> pausar.
    2. Si una regla IGNORE coincide -> nunca pausar (reduce ruido: estaticos, etc.).
    3. Si una regla INTERCEPT coincide -> pausar, aunque el interruptor maestro
       este apagado para todo lo demas.
    IGNORE tiene prioridad sobre INTERCEPT cuando ambas coinciden.
    """

    __tablename__ = "proxy_intercept_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), nullable=False)
    action: Mapped[InterceptRuleAction] = mapped_column(
        Enum(InterceptRuleAction), default=InterceptRuleAction.IGNORE
    )
    host_pattern: Mapped[str] = mapped_column(String(255), default="*")
    path_prefix: Mapped[str] = mapped_column(String(255), default="")
    method: Mapped[str] = mapped_column(String(16), default="*")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    note: Mapped[str] = mapped_column(String(500), default="")

    project: Mapped[Project] = relationship(back_populates="intercept_rules")


class MatchReplaceStage(str, enum.Enum):
    REQUEST = "request"
    RESPONSE = "response"


class MatchReplaceTarget(str, enum.Enum):
    HEADER = "header"
    BODY = "body"
    URL = "url"


class MatchReplaceRule(Base):
    """Regla que MODIFICA automaticamente cada solicitud/respuesta que pasa
    por el proxy y coincide con `host_pattern` (sin pausar nada - para eso
    esta `ProxyInterceptRule`). Por ejemplo: inyectar un header de
    autorizacion en cada request, o reemplazar un dominio por otro en el
    cuerpo de la respuesta.

    `match_pattern` es una regex de Python; para `target == URL` se aplica
    sobre la URL completa, para `HEADER` sobre cada linea "Nombre: Valor"
    de los headers, y para `BODY` sobre el cuerpo decodificado como texto
    (si el cuerpo no es texto valido, la regla se ignora silenciosamente
    para esa transaccion en vez de corromper bytes binarios).
    """

    __tablename__ = "proxy_match_replace_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    stage: Mapped[MatchReplaceStage] = mapped_column(
        Enum(MatchReplaceStage), default=MatchReplaceStage.REQUEST
    )
    target: Mapped[MatchReplaceTarget] = mapped_column(
        Enum(MatchReplaceTarget), default=MatchReplaceTarget.HEADER
    )
    match_pattern: Mapped[str] = mapped_column(String(500), default="")
    replace_with: Mapped[str] = mapped_column(String(500), default="")
    host_pattern: Mapped[str] = mapped_column(String(255), default="*")
    note: Mapped[str] = mapped_column(String(500), default="")

    project: Mapped[Project] = relationship(back_populates="match_replace_rules")


class CrawledPage(Base):
    """Un recurso descubierto por el Crawler (pagina, endpoint de API,
    archivo JS, entrada de sitemap, etc.).

    `parent_url` registra desde donde se descubrio (forma un arbol de
    descubrimiento, no un grafo general: una URL ya visitada no se vuelve
    a encolar, por lo que los ciclos se cortan en el propio rastreo).
    """

    __tablename__ = "crawled_pages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), nullable=False)

    url: Mapped[str] = mapped_column(Text, nullable=False)
    method: Mapped[str] = mapped_column(String(16), default="GET")
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    content_type: Mapped[str] = mapped_column(String(255), default="")
    title: Mapped[str] = mapped_column(String(500), default="")
    depth: Mapped[int] = mapped_column(Integer, default=0)
    parent_url: Mapped[str] = mapped_column(Text, default="")
    discovered_via: Mapped[str] = mapped_column(String(32), default="link")  # link|script|js-endpoint|sitemap|seed
    content_hash: Mapped[str] = mapped_column(String(64), default="")
    is_duplicate: Mapped[bool] = mapped_column(Boolean, default=False)
    params: Mapped[list] = mapped_column(JSON, default=list)
    forms: Mapped[list] = mapped_column(JSON, default=list)
    error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    project: Mapped[Project] = relationship(back_populates="crawled_pages")


class Severity(str, enum.Enum):
    """Que tan grave podria ser el hallazgo (no cuantas pruebas lo respaldan)."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ConfidenceLevel(str, enum.Enum):
    """Que tan solida es la evidencia detras del hallazgo (ver seccion 7/12
    de la especificacion: severidad, confianza y prioridad son conceptos
    distintos y no se deben mezclar en un solo numero sin explicar como
    se calcula).
    """

    CONFIRMED = "confirmed"
    HIGH_CONFIDENCE = "high_confidence"
    POTENTIAL = "potential"
    INFORMATIVE = "informative"
    NOT_REPRODUCIBLE = "not_reproducible"


class FindingStatus(str, enum.Enum):
    NEW = "new"
    CONFIRMED_BY_ANALYST = "confirmed_by_analyst"
    FALSE_POSITIVE = "false_positive"
    IGNORED = "ignored"
    # "resolved" lo pone la reverificacion cuando el hallazgo ya no aparece
    # al reenviar su solicitud (probable correccion). Se guarda como texto,
    # asi que bases de datos viejas lo leen sin problema.
    RESOLVED = "resolved"
    # "regressed" lo pone un re-escaneo automatico (ver
    # ProjectManager._replace_findings_for_transaction) cuando el MISMO
    # rule_id, en la MISMA transaccion y motor, ya estaba marcado RESOLVED
    # y vuelve a aparecer - algo que se dio por corregido y volvio a
    # romperse (Security Regression Intelligence).
    REGRESSED = "regressed"


class Finding(Base):
    """Un hallazgo de seguridad (pasivo o activo) sobre una transaccion
    HTTP concreta. La tabla es generica a proposito: la usaran tanto el
    escaner pasivo (Fase 5) como el motor de reglas activas (fases
    posteriores), para no duplicar el modelo de datos.
    """

    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), nullable=False)
    transaction_id: Mapped[int | None] = mapped_column(
        ForeignKey("http_transactions.id"), nullable=True
    )

    engine: Mapped[str] = mapped_column(String(16), default="passive")  # passive|active
    rule_id: Mapped[str] = mapped_column(String(100), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(100), default="")
    severity: Mapped[Severity] = mapped_column(Enum(Severity), default=Severity.INFORMATIONAL)
    confidence: Mapped[ConfidenceLevel] = mapped_column(
        Enum(ConfidenceLevel), default=ConfidenceLevel.INFORMATIVE
    )
    url: Mapped[str] = mapped_column(Text, default="")
    method: Mapped[str] = mapped_column(String(16), default="")
    evidence: Mapped[str] = mapped_column(Text, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    recommendation: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[FindingStatus] = mapped_column(Enum(FindingStatus), default=FindingStatus.NEW)
    analyst_notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    project: Mapped[Project] = relationship(back_populates="findings")
    evidence_images: Mapped[list["FindingEvidenceImage"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )


class FindingEvidenceImage(Base):
    """Una captura de pantalla adjuntada a un hallazgo por el analista
    (pegada con Ctrl+V). Se guarda el PNG dentro del propio .vfproj, para
    que el proyecto sea un unico archivo autocontenido, y se incrusta en
    el informe PDF."""

    __tablename__ = "finding_evidence_images"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), nullable=False)
    image_png: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    caption: Mapped[str] = mapped_column(String(300), default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    finding: Mapped[Finding] = relationship(back_populates="evidence_images")


class FindingCvssScore(Base):
    """Puntaje CVSS 3.1 asignado manualmente por el analista a un
    hallazgo. Tabla separada (en vez de columnas nuevas en ``findings``)
    porque este proyecto no tiene migraciones: ``create_all`` crea tablas
    que faltan pero no agrega columnas a una tabla ya existente, y los
    proyectos .vfproj viejos tienen que seguir abriendo sin romperse."""

    __tablename__ = "finding_cvss_scores"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("findings.id"), nullable=False, unique=True
    )
    vector: Mapped[str] = mapped_column(String(120), nullable=False)
    updated_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    finding: Mapped[Finding] = relationship()


class ScanSnapshot(Base):
    """Una 'foto' del desglose de hallazgos por severidad en un momento
    dado. Se guarda una cada vez que termina un escaneo (pasivo o
    activo), para poder graficar la tendencia entre MAS de dos escaneos
    en el Dashboard (el comparador de informes de la seccion 14 solo
    compara de a dos a la vez)."""

    __tablename__ = "scan_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), nullable=False)
    taken_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    # JSON plano {"critical": 2, "high": 5, ...}; una tabla de conteos por
    # severidad habria sido mas "normal", pero el desglose es chico y fijo
    # (5 severidades) y guardarlo como JSON evita una tabla hija mas.
    severity_counts_json: Mapped[str] = mapped_column(Text, default="{}")
    total_findings: Mapped[int] = mapped_column(Integer, default=0)

    project: Mapped[Project] = relationship()


class ApiSpec(Base):
    """Una especificacion OpenAPI/Swagger importada para un proyecto.

    Se guarda el contenido crudo (JSON o YAML, tal como lo entrego el
    usuario) en vez de solo la version parseada, para poder re-parsear
    si el parser mejora y para que el usuario pueda volver a exportar
    exactamente lo que importo.
    """

    __tablename__ = "api_specs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), nullable=False)

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    format: Mapped[str] = mapped_column(String(16), default="json")  # "json" | "yaml"
    raw_content: Mapped[str] = mapped_column(Text, nullable=False)
    imported_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    project: Mapped[Project] = relationship(back_populates="api_specs")


class AuthProfile(Base):
    """Un perfil de autenticacion de prueba (seccion 11 de la
    especificacion): un conjunto de encabezados a aplicar a una
    solicitud para actuar como un usuario/rol determinado.

    `headers` guarda el conjunto completo (ej. {"Authorization": "Bearer
    ..."} o {"Cookie": "session=..."}). La UI SIEMPRE debe mostrar estos
    valores redactados (ver core.http_client.redact_headers) salvo en el
    propio formulario de edicion del perfil; nunca se incluyen en
    registros de auditoria ni se exportan en informes por defecto.
    """

    __tablename__ = "auth_profiles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), nullable=False)

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    role_label: Mapped[str] = mapped_column(String(100), default="")  # ej. "admin", "usuario normal"
    auth_type: Mapped[str] = mapped_column(String(32), default="custom_header")  # none|cookie|bearer|basic|custom_header
    headers: Mapped[dict] = mapped_column(JSON, default=dict)
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    project: Mapped[Project] = relationship(back_populates="auth_profiles")


class CustomRule(Base):
    """Una regla de analisis pasivo definida por el usuario (seccion 11
    de la especificacion original: "Sistema de reglas y extensiones").

    Es deliberadamente DECLARATIVA (un patron a buscar, no codigo a
    ejecutar): el "sandboxing" aqui no es un sandbox de ejecucion, es la
    ausencia total de ejecucion arbitraria. Una regla personalizada solo
    puede describir una condicion sobre encabezados/cuerpo ya
    descargados (ver core.extensions.engine), igual que las reglas
    integradas del escaner pasivo, nunca abrir un socket ni tocar el
    sistema de archivos.
    """

    __tablename__ = "custom_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), nullable=False)

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(100), default="custom")
    severity: Mapped[Severity] = mapped_column(Enum(Severity), default=Severity.INFORMATIONAL)
    confidence: Mapped[ConfidenceLevel] = mapped_column(
        Enum(ConfidenceLevel), default=ConfidenceLevel.POTENTIAL
    )
    # match_type: "header_missing" | "header_present" | "header_regex" | "body_regex"
    match_type: Mapped[str] = mapped_column(String(32), nullable=False)
    match_target: Mapped[str] = mapped_column(String(255), default="")  # nombre del header, si aplica
    pattern: Mapped[str] = mapped_column(Text, default="")  # regex, para header_regex/body_regex
    description: Mapped[str] = mapped_column(Text, default="")
    recommendation: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    project: Mapped[Project] = relationship(back_populates="custom_rules")


class WebSocketMessage(Base):
    """Un mensaje individual (un frame WS, no reensamblado en fragmentos)
    capturado por el proxy en una conexion WebSocket relevada.

    El proxy relevado es transparente a nivel de bytes (nunca re-escribe
    ni re-enmascara un frame que reenvia tal cual al otro lado): esta
    tabla es solo el HISTORIAL de lo observado, igual que `HttpTransaction`
    lo es para HTTP. No hay edicion/pausa de mensajes WS en esta fase
    (ver core.proxy.websocket_proxy); eso queda documentado como una
    limitacion conocida, no simulado como si existiera.
    """

    __tablename__ = "websocket_messages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), nullable=False)

    connection_id: Mapped[str] = mapped_column(String(64), nullable=False)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    direction: Mapped[str] = mapped_column(String(32), nullable=False)  # client_to_server|server_to_client
    opcode: Mapped[str] = mapped_column(String(16), nullable=False)  # text|binary|close|ping|pong
    payload_preview: Mapped[str] = mapped_column(Text, default="")
    payload_size: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    project: Mapped[Project] = relationship(back_populates="websocket_messages")
