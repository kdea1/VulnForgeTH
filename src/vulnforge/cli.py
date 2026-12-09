"""Modo CLI/headless: integrar VulnForgeTH en un pipeline de CI
sin abrir la interfaz grafica.

No reemplaza al flujo interactivo: opera sobre un `.vfproj` que ya
tiene historial HTTP capturado (via Proxy, Repeater o Crawler en una
sesion interactiva previa, o preparado de antemano) - este modulo no
genera trafico nuevo contra un objetivo por su cuenta. Lo que SI hace,
sin interfaz grafica y con codigo de salida apto para un pipeline:

- Crear un proyecto y agregarle reglas de alcance.
- Re-correr los escaneres (pasivo, activo, reglas personalizadas,
  correlacion CVE) sobre el historial ya capturado.
- Exportar un informe (json/html/csv/sarif).
- "Gatear" el pipeline: salir con codigo distinto de cero si hay algun
  hallazgo igual o mas grave que un umbral de severidad dado - el caso
  de uso central de integrar esto en CI (romper el build si aparece
  algo critico/alto, por ejemplo).
- "monitor": pensado para correr sin supervision en un horario
  programado (ej. una tarea de Windows/cron diaria) - re-escanea,
  compara contra la corrida anterior (guardada como JSON junto al
  proyecto) y, si aparece algo NUEVO, avisa por un webhook (Slack/
  Discord/generico). Esta herramienta nunca registra ella misma esa
  tarea programada - eso queda para que el usuario lo configure a
  proposito, como una decision suya.

Ejemplos:
    python -m vulnforge.cli init-project "Mi API" --allow-private
    python -m vulnforge.cli add-scope proyecto.vfproj --host "api.test"
    python -m vulnforge.cli scan proyecto.vfproj --passive --active
    python -m vulnforge.cli report proyecto.vfproj --format sarif --out informe.sarif
    python -m vulnforge.cli ci-gate proyecto.vfproj --fail-on high
    python -m vulnforge.cli monitor proyecto.vfproj --passive --webhook https://hooks.slack.com/... --webhook-format slack
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from vulnforge.core.models import ScopeRuleType, Severity
from vulnforge.core.monitoring.webhook import send_webhook_notification
from vulnforge.core.project_manager import OpenProject, ProjectManager, _slugify
from vulnforge.core.reports import exporters
from vulnforge.core.reports.generator import build_report
from vulnforge.core.reports.scan_diff import compare_scans
from vulnforge.core.scanner.active.engine import ActiveScanConfig

_SEVERITY_ORDER = [
    Severity.INFORMATIONAL, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL,
]


def _severity_rank(value) -> int:
    severity = value.value if hasattr(value, "value") else value
    for i, s in enumerate(_SEVERITY_ORDER):
        if s.value == severity:
            return i
    return -1


# De menos a mas solido (mismo orden que core.chains.engine). El gate usa
# esto para no romper el build por una heuristica sin confirmar: una
# correlacion POTENTIAL (ej. una fuente de taint cerca de un sink) puede
# ser HIGH de impacto SI se confirma, pero por si sola no deberia tumbar
# un pipeline. Por defecto el gate solo cuenta hallazgos de confianza
# 'high_confidence' o mayor; se puede bajar el piso con --min-confidence.
_CONFIDENCE_ORDER = ["informative", "potential", "high_confidence", "confirmed"]


def _confidence_rank(value) -> int:
    confidence = value.value if hasattr(value, "value") else (value or "")
    try:
        return _CONFIDENCE_ORDER.index(confidence)
    except ValueError:
        return 0


def _open_project(path_str: str) -> OpenProject:
    """Puede lanzar FileNotFoundError - `main()` la atrapa y la convierte
    en un mensaje por stderr + codigo de salida 2, en vez de un
    traceback crudo (esto corre en un pipeline de CI, no en una consola
    interactiva)."""
    path = Path(path_str)
    return ProjectManager(projects_dir=path.parent).open_project(path)


def cmd_init_project(args: argparse.Namespace) -> int:
    kwargs = {"projects_dir": Path(args.dir)} if args.dir else {}
    manager = ProjectManager(**kwargs)
    project = manager.create_project(
        name=args.name, description=args.description or "", allow_private_targets=args.allow_private
    )
    path = manager.projects_dir / f"{_slugify(args.name)}.vfproj"
    print(f"Proyecto creado: {path}")
    print(f"id interno: {project.model.id}")
    return 0


def cmd_add_scope(args: argparse.Namespace) -> int:
    project = _open_project(args.project)
    rule_type = ScopeRuleType.DENY if args.type == "deny" else ScopeRuleType.ALLOW
    rule = project.add_scope_rule(
        host_pattern=args.host, rule_type=rule_type, path_prefix=args.path or "", note=args.note or ""
    )
    print(f"Regla de alcance agregada: {rule.rule_type.value} {rule.host_pattern}{rule.path_prefix}")
    return 0


def _run_scans(project: OpenProject, args: argparse.Namespace) -> int:
    """Compartido entre `scan` y `monitor`: corre los escaneres elegidos
    y devuelve cuantos hallazgos se guardaron en total. Devuelve -1 si
    no se eligio ningun escaner (el llamador decide que hacer con eso)."""
    total = 0
    if args.passive:
        n, errors = project.scan_history_passively()
        print(f"Escaner pasivo: {n} hallazgos")
        for err in errors:
            print(f"  aviso: {err}", file=sys.stderr)
        total += n
    if args.custom_rules:
        n = project.scan_history_custom_rules()
        print(f"Reglas personalizadas: {n} hallazgos")
        total += n
    if args.cve:
        n, errors = project.scan_history_for_cve_correlation()
        print(f"Correlacion CVE: {n} hallazgos")
        for err in errors:
            print(f"  aviso: {err}", file=sys.stderr)
        total += n
    if args.active:
        config = ActiveScanConfig(include_mutating_methods=args.include_mutating)
        session_check_url = getattr(args, "session_check_url", None)
        session_check_headers = None
        if session_check_url:
            profile_name = getattr(args, "session_check_profile", None)
            if not profile_name:
                print(
                    "  aviso: --session-check-url requiere --session-check-profile; "
                    "reverificacion de sesion omitida.",
                    file=sys.stderr,
                )
                session_check_url = None
            else:
                profile = next((p for p in project.list_auth_profiles() if p.name == profile_name), None)
                if profile is None:
                    print(
                        f"  aviso: no existe el perfil '{profile_name}'; reverificacion de sesion omitida.",
                        file=sys.stderr,
                    )
                    session_check_url = None
                else:
                    session_check_headers = profile.headers
        n, errors = project.scan_history_actively(
            config, session_check_url=session_check_url, session_check_headers=session_check_headers
        )
        print(f"Escaner activo: {n} hallazgos")
        for err in errors:
            print(f"  aviso: {err}", file=sys.stderr)
        total += n
    if not any([args.passive, args.custom_rules, args.cve, args.active]):
        return -1
    return total


def cmd_scan(args: argparse.Namespace) -> int:
    project = _open_project(args.project)
    total = _run_scans(project, args)
    if total < 0:
        print(
            "No se eligio ningun escaner (--passive/--active/--custom-rules/--cve); nada que hacer.",
            file=sys.stderr,
        )
        return 2
    print(f"Total: {total} hallazgos guardados en el proyecto.")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    project = _open_project(args.project)
    report = build_report(project)
    out_path = Path(args.out)

    if args.format == "json":
        out_path.write_text(exporters.to_json(report), encoding="utf-8")
    elif args.format == "html":
        out_path.write_text(exporters.to_html(report), encoding="utf-8")
    elif args.format == "csv":
        out_path.write_text(exporters.to_csv(report), encoding="utf-8")
    elif args.format == "sarif":
        out_path.write_text(exporters.to_sarif(report), encoding="utf-8")
    elif args.format == "pdf":
        from vulnforge.core.reports.pdf import write_pdf

        write_pdf(report, out_path)
    else:  # pragma: no cover - argparse ya restringe los valores validos
        raise ValueError(f"Formato desconocido: {args.format}")

    print(f"Informe ({args.format}) escrito en {out_path}")
    return 0


def cmd_export_evidence(args: argparse.Namespace) -> int:
    project = _open_project(args.project)
    finding_ids = None
    if args.finding_ids:
        finding_ids = [int(x) for x in args.finding_ids.split(",") if x.strip()]
    out_path = Path(args.out)
    project.export_verifiable_evidence_package(out_path, finding_ids=finding_ids)
    print(f"Paquete de evidencia verificable escrito en {out_path}")
    return 0


def cmd_verify_evidence(args: argparse.Namespace) -> int:
    from vulnforge.core.evidence.verify_package import verify_package

    result = verify_package(Path(args.package), expected_signer_fingerprint=args.expect_fingerprint)
    print(result.reason)
    if result.tampered_files:
        print(f"Archivos alterados: {result.tampered_files}", file=sys.stderr)
    if result.missing_files:
        print(f"Archivos faltantes: {result.missing_files}", file=sys.stderr)
    if args.expect_fingerprint and result.fingerprint_matches is False:
        print(f"Huella esperada:  {args.expect_fingerprint}", file=sys.stderr)
        print(f"Huella del firmante: {result.signer_fingerprint}", file=sys.stderr)
    return 0 if result.valid else 1


def cmd_show_signing_fingerprint(args: argparse.Namespace) -> int:
    from vulnforge.core.evidence.signing import current_installation_fingerprint

    fingerprint = current_installation_fingerprint()
    print(fingerprint)
    print(
        "Compartí esta huella con quien vaya a recibir tus paquetes de evidencia, por un canal "
        "de confianza (no por el mismo .zip) - asi pueden verificar con --expect-fingerprint que "
        "el paquete realmente viene de esta instalacion y no de una clave cualquiera auto-generada.",
        file=sys.stderr,
    )
    return 0


def cmd_ci_gate(args: argparse.Namespace) -> int:
    project = _open_project(args.project)
    report = build_report(project)

    if args.out:
        fmt = args.format or "sarif"
        out_path = Path(args.out)
        content = {
            "json": exporters.to_json, "html": exporters.to_html,
            "csv": exporters.to_csv, "sarif": exporters.to_sarif,
        }[fmt](report)
        out_path.write_text(content, encoding="utf-8")
        print(f"Informe ({fmt}) escrito en {out_path}")

    threshold_rank = _severity_rank(args.fail_on)
    min_confidence_rank = _confidence_rank(args.min_confidence)
    severe = [f for f in report.findings if _severity_rank(f.severity) >= threshold_rank]
    offending = [f for f in severe if _confidence_rank(f.confidence) >= min_confidence_rank]
    excluded = len(severe) - len(offending)

    print(f"Hallazgos totales: {len(report.findings)}")
    for severity in reversed(_SEVERITY_ORDER):
        count = report.severity_counts.get(severity.value, 0)
        if count:
            print(f"  {severity.value}: {count}")

    if offending:
        print(
            f"\nFALLO: {len(offending)} hallazgo(s) con severidad >= '{args.fail_on}' y confianza >= "
            f"'{args.min_confidence}':",
            file=sys.stderr,
        )
        for f in offending[:20]:
            print(f"  [{f.severity}/{f.confidence}] {f.title} ({f.method} {f.url})", file=sys.stderr)
        return 1

    if excluded:
        print(
            f"\nOK: ningun hallazgo con severidad >= '{args.fail_on}' y confianza >= "
            f"'{args.min_confidence}' ({excluded} quedaron fuera por confianza menor; "
            "baja el piso con --min-confidence para contarlos)."
        )
    else:
        print(f"\nOK: ningun hallazgo con severidad >= '{args.fail_on}'.")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    from vulnforge.core.validation import load_corpus, run_validation
    from vulnforge.core.validation.corpus import CorpusError
    from vulnforge.core.validation.report import render_report

    try:
        cases = load_corpus(args.corpus)
    except CorpusError as exc:
        print(f"Corpus invalido: {exc}", file=sys.stderr)
        return 2
    if not cases:
        print("El corpus no tiene casos.", file=sys.stderr)
        return 2

    report = run_validation(cases, strict=args.strict, ignore=frozenset(args.ignore or []))
    print(render_report(report))

    problems = []
    if report.precision < args.min_precision:
        problems.append(f"precision {report.precision * 100:.1f}% < minimo {args.min_precision * 100:.1f}%")
    if report.recall < args.min_recall:
        problems.append(f"recall {report.recall * 100:.1f}% < minimo {args.min_recall * 100:.1f}%")
    if problems:
        print("\nFALLO: " + "; ".join(problems), file=sys.stderr)
        return 1
    print("\nOK: motores dentro de los umbrales de precision/recall.")
    return 0


def _gate_report(report, args) -> int:
    from vulnforge.core.validation.report import render_report

    print(render_report(report))
    problems = []
    if report.precision < args.min_precision:
        problems.append(f"precision {report.precision * 100:.1f}% < minimo {args.min_precision * 100:.1f}%")
    if report.recall < args.min_recall:
        problems.append(f"recall {report.recall * 100:.1f}% < minimo {args.min_recall * 100:.1f}%")
    if problems:
        print("\nFALLO: " + "; ".join(problems), file=sys.stderr)
        return 1
    print("\nOK: motores dentro de los umbrales de precision/recall.")
    return 0


def cmd_validate_live(args: argparse.Namespace) -> int:
    from vulnforge.core.scanner.active.engine import ActiveScanConfig
    from vulnforge.core.validation.corpus import CorpusError
    from vulnforge.core.validation.live import load_live_target, run_live_validation

    try:
        target = load_live_target(args.target, base_url_override=args.base_url)
    except CorpusError as exc:
        print(f"Objetivo invalido: {exc}", file=sys.stderr)
        return 2

    config = ActiveScanConfig(include_mutating_methods=args.include_mutating)
    ignore = frozenset(args.ignore or [])

    def _run(tgt) -> int:
        report = run_live_validation(tgt, config=config, strict=args.strict, ignore=ignore)
        return _gate_report(report, args)

    if args.docker_image:
        from vulnforge.core.validation.docker_target import DockerTarget, docker_available
        if not docker_available():
            print(
                "Docker no esta disponible (demonio apagado o no instalado). Levanta el objetivo "
                "a mano y pasa --base-url, o arranca Docker Desktop.",
                file=sys.stderr,
            )
            return 2
        try:
            with DockerTarget(
                image=args.docker_image, host_port=args.host_port,
                container_port=args.container_port, ready_path=args.ready_path,
            ) as managed:
                target.base_url = managed.base_url
                return _run(target)
        except RuntimeError as exc:
            print(f"Error con el contenedor: {exc}", file=sys.stderr)
            return 2

    return _run(target)


def cmd_monitor(args: argparse.Namespace) -> int:
    from vulnforge.core.licensing.store import is_pro_unlocked

    if not is_pro_unlocked():
        print(
            "El monitoreo continuo es una funcion Pro: activa una licencia con el boton 'Pro' "
            "de la app (o con core.licensing.store.save_license_key) antes de usar este comando.",
            file=sys.stderr,
        )
        return 3

    project = _open_project(args.project)
    total = _run_scans(project, args)
    if total < 0:
        print(
            "No se eligio ningun escaner (--passive/--active/--custom-rules/--cve); nada que hacer.",
            file=sys.stderr,
        )
        return 2

    report = build_report(project)
    project_path = Path(args.project)
    baseline_path = Path(args.baseline) if args.baseline else project_path.with_suffix(".baseline.json")

    is_first_run = not baseline_path.exists()
    previous_findings = []
    if not is_first_run:
        previous_report = exporters.from_json(baseline_path.read_text(encoding="utf-8"))
        previous_findings = previous_report.findings

    diff = compare_scans(previous_findings, report.findings)
    baseline_path.write_text(exporters.to_json(report), encoding="utf-8")

    if is_first_run:
        print(f"Primera corrida: se guardo la base de comparacion en {baseline_path}. Nada que comparar todavia.")
        return 0

    summary = diff.summary
    print(
        f"Nuevos: {summary['nuevos']}  Corregidos: {summary['corregidos']}  "
        f"Persistentes: {summary['persistentes']}  Cambios de severidad: {summary['cambios_de_severidad']}"
    )
    for f in diff.new_findings:
        print(f"  NUEVO [{f.severity}] {f.title} ({f.method} {f.url})")

    if diff.new_findings and args.webhook:
        ok, err = send_webhook_notification(
            args.webhook, project.model.name, summary, [f.title for f in diff.new_findings],
            webhook_format=args.webhook_format,
        )
        if ok:
            print(f"Aviso enviado al webhook ({args.webhook_format}).")
        else:
            print(f"No se pudo avisar al webhook: {err}", file=sys.stderr)

    return 1 if diff.new_findings else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vulnforge-cli", description="VulnForgeTH - modo headless para pipelines de CI."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init-project", help="Crear un nuevo proyecto .vfproj")
    p_init.add_argument("name")
    p_init.add_argument("--description", default="")
    p_init.add_argument("--allow-private", action="store_true", help="Modo laboratorio (IPs privadas permitidas)")
    p_init.add_argument("--dir", default=None, help="Carpeta donde crear el .vfproj (por defecto, ~/.vulnforge/projects)")
    p_init.set_defaults(func=cmd_init_project)

    p_scope = sub.add_parser("add-scope", help="Agregar una regla de alcance a un proyecto existente")
    p_scope.add_argument("project", help="Ruta al archivo .vfproj")
    p_scope.add_argument("--host", required=True, help="Patron de host (ej. '*.objetivo.test')")
    p_scope.add_argument("--type", choices=["allow", "deny"], default="allow")
    p_scope.add_argument("--path", default="")
    p_scope.add_argument("--note", default="")
    p_scope.set_defaults(func=cmd_add_scope)

    p_scan = sub.add_parser("scan", help="Re-correr escaneres sobre el historial HTTP ya capturado")
    p_scan.add_argument("project", help="Ruta al archivo .vfproj")
    p_scan.add_argument("--passive", action="store_true")
    p_scan.add_argument("--active", action="store_true", help="Envia solicitudes de prueba reales (dentro del alcance)")
    p_scan.add_argument("--custom-rules", action="store_true")
    p_scan.add_argument("--cve", action="store_true", help="Correlacion con el NVD publico (requiere red)")
    p_scan.add_argument(
        "--include-mutating", action="store_true",
        help="Permite que el escaner activo prueba metodos POST/PUT/DELETE (requiere --active)",
    )
    p_scan.add_argument(
        "--session-check-url", default=None,
        help="URL de prueba para reverificar la sesion cada 20 transacciones durante --active "
        "(requiere --session-check-profile); corta el escaneo si detecta 401/403.",
    )
    p_scan.add_argument(
        "--session-check-profile", default=None,
        help="Nombre del perfil de autenticacion (ya guardado en el proyecto) cuyos encabezados "
        "se usan para la reverificacion de sesion.",
    )
    p_scan.set_defaults(func=cmd_scan)

    p_report = sub.add_parser("report", help="Exportar un informe del proyecto")
    p_report.add_argument("project", help="Ruta al archivo .vfproj")
    p_report.add_argument("--format", choices=["json", "html", "csv", "sarif", "pdf"], required=True)
    p_report.add_argument("--out", required=True)
    p_report.set_defaults(func=cmd_report)

    p_evidence_export = sub.add_parser(
        "export-evidence", help="Exportar paquete de evidencia verificable firmado (.zip)"
    )
    p_evidence_export.add_argument("project", help="Ruta al archivo .vfproj")
    p_evidence_export.add_argument("--out", required=True, help="Ruta del .zip a generar")
    p_evidence_export.add_argument(
        "--finding-ids", default=None,
        help="IDs de hallazgos separados por coma a incluir (por defecto, todos los del proyecto)",
    )
    p_evidence_export.set_defaults(func=cmd_export_evidence)

    p_evidence_verify = sub.add_parser(
        "verify-evidence", help="Verificar la firma y los hashes de un paquete de evidencia exportado"
    )
    p_evidence_verify.add_argument("package", help="Ruta al archivo .zip a verificar")
    p_evidence_verify.add_argument(
        "--expect-fingerprint", default=None,
        help=(
            "Huella de clave publica esperada (ver 'show-signing-fingerprint'), para confirmar que "
            "el paquete fue firmado por una instalacion especifica y no por una clave cualquiera "
            "auto-generada. Opcional: sin esto solo se verifica consistencia interna."
        ),
    )
    p_evidence_verify.set_defaults(func=cmd_verify_evidence)

    p_show_fingerprint = sub.add_parser(
        "show-signing-fingerprint",
        help="Mostrar la huella de la clave de firma de evidencia de ESTA instalacion",
    )
    p_show_fingerprint.set_defaults(func=cmd_show_signing_fingerprint)

    p_gate = sub.add_parser(
        "ci-gate", help="Salir con codigo 1 si hay hallazgos >= una severidad (para romper el build)"
    )
    p_gate.add_argument("project", help="Ruta al archivo .vfproj")
    p_gate.add_argument(
        "--min-confidence", choices=list(_CONFIDENCE_ORDER), default="high_confidence",
        help=(
            "Confianza minima para que un hallazgo rompa el build (default: high_confidence). "
            "Asi una heuristica POTENTIAL no tumba el pipeline por si sola; baja a 'potential' o "
            "'informative' para contar tambien las no confirmadas."
        ),
    )
    p_gate.add_argument(
        "--fail-on", choices=[s.value for s in _SEVERITY_ORDER], default="high",
        help="Severidad minima que hace fallar el pipeline (por defecto: high)",
    )
    p_gate.add_argument("--format", choices=["json", "html", "csv", "sarif"], default=None)
    p_gate.add_argument("--out", default=None, help="Tambien exportar el informe a esta ruta")
    p_gate.set_defaults(func=cmd_ci_gate)

    p_monitor = sub.add_parser(
        "monitor",
        help="Re-escanear, comparar contra la corrida anterior y avisar por webhook si hay algo nuevo",
    )
    p_monitor.add_argument("project", help="Ruta al archivo .vfproj")
    p_monitor.add_argument("--passive", action="store_true")
    p_monitor.add_argument("--active", action="store_true", help="Envia solicitudes de prueba reales (dentro del alcance)")
    p_monitor.add_argument("--custom-rules", action="store_true")
    p_monitor.add_argument("--cve", action="store_true")
    p_monitor.add_argument("--include-mutating", action="store_true")
    p_monitor.add_argument(
        "--session-check-url", default=None,
        help="URL de prueba para reverificar la sesion durante --active (requiere --session-check-profile).",
    )
    p_monitor.add_argument(
        "--session-check-profile", default=None,
        help="Nombre del perfil de autenticacion guardado en el proyecto a usar para la reverificacion.",
    )
    p_monitor.add_argument(
        "--baseline", default=None,
        help="Ruta del JSON de comparacion (por defecto, junto al proyecto: <proyecto>.baseline.json)",
    )
    p_monitor.add_argument("--webhook", default=None, help="URL a la que avisar si aparece algo nuevo")
    p_monitor.add_argument("--webhook-format", choices=["generic", "slack", "discord"], default="generic")
    p_monitor.set_defaults(func=cmd_monitor)

    p_validate = sub.add_parser(
        "validate",
        help="Correr los motores contra un corpus etiquetado y medir precision/recall (ground-truth)",
    )
    p_validate.add_argument("corpus", help="Ruta a un .json de casos o a un directorio de casos")
    p_validate.add_argument(
        "--strict", action="store_true",
        help="Contar como falso positivo cualquier deteccion no declarada en expected (menos --ignore)",
    )
    p_validate.add_argument(
        "--ignore", nargs="*", default=None,
        help="rule_id a tratar como ruido conocido (no cuentan como FP) en modo --strict",
    )
    p_validate.add_argument(
        "--min-precision", type=float, default=0.0,
        help="Precision minima [0..1] para no fallar el comando (default 0.0 = no gatea)",
    )
    p_validate.add_argument(
        "--min-recall", type=float, default=0.0,
        help="Recall minimo [0..1] para no fallar el comando (default 0.0 = no gatea)",
    )
    p_validate.set_defaults(func=cmd_validate)

    p_validate_live = sub.add_parser(
        "validate-live",
        help="Correr el motor ACTIVO contra un objetivo vivo (app vulnerable en Docker) y medir precision/recall",
    )
    p_validate_live.add_argument("target", help="Ruta al JSON del objetivo (name, base_url, probes)")
    p_validate_live.add_argument(
        "--base-url", default=None,
        help="Reemplaza el base_url del archivo (ej. el host:puerto real del contenedor)",
    )
    p_validate_live.add_argument(
        "--include-mutating", action="store_true",
        help="Permitir probar metodos no idempotentes (POST/PUT/...). Envia solicitudes que cambian estado.",
    )
    p_validate_live.add_argument("--strict", action="store_true")
    p_validate_live.add_argument("--ignore", nargs="*", default=None)
    p_validate_live.add_argument("--min-precision", type=float, default=0.0)
    p_validate_live.add_argument("--min-recall", type=float, default=0.0)
    p_validate_live.add_argument(
        "--docker-image", default=None,
        help="Opcional: levantar este objetivo en Docker (requiere el demonio corriendo) y apagarlo al terminar",
    )
    p_validate_live.add_argument("--host-port", type=int, default=3000)
    p_validate_live.add_argument("--container-port", type=int, default=3000)
    p_validate_live.add_argument("--ready-path", default="/", help="Ruta para chequear que el objetivo este listo")
    p_validate_live.set_defaults(func=cmd_validate_live)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
