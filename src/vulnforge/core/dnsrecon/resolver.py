"""DNS & Assets (seccion 17): consultas DNS controladas sobre un
dominio que el analista escribe explicitamente.

Deliberadamente NO incluye enumeracion automatica de subdominios ni
escaneo de rangos de IP: la especificacion original pide evitar
convertir este modulo en "un motor de exploracion indiscriminada de
direcciones IP". Solo resuelve los tipos de registro estandar para un
host ya autorizado en el alcance del proyecto.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from dataclasses import dataclass, field

import dns.exception
import dns.resolver

from vulnforge.core.scope_manager import ScopeManager

RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME")

# Resolvers publicos usados como respaldo: el resolver del sistema a veces
# incluye direcciones privadas (de una VPN, un sandbox, un router) que no
# responden y tampoco rechazan la conexion, lo que puede hacer que una
# consulta se cuelgue mucho mas alla del timeout "logico" configurado en
# dnspython (su `lifetime` es un acumulado por intento/servidor, no una
# cota dura por hilo del sistema operativo). Por eso cada consulta se
# ejecuta con un limite de tiempo de pared impuesto desde afuera
# (ThreadPoolExecutor + future.result(timeout=...)), y si el resolver del
# sistema no contesta a tiempo, se reintenta una vez contra estos.
_FALLBACK_NAMESERVERS = ["1.1.1.1", "8.8.8.8"]
_PER_ATTEMPT_WALL_CLOCK_SECONDS = 5.0


@dataclass
class DnsLookupResult:
    domain: str
    records: dict[str, list[str]] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)
    blocked_reason: str = ""


def _query_with_hard_timeout(resolver: dns.resolver.Resolver, domain: str, record_type: str, wall_clock: float):
    """Ejecuta resolver.resolve(...) en un hilo aparte y le impone un
    limite de tiempo real (de pared) que dnspython por si solo no siempre
    respeta si un servidor configurado es inalcanzable en silencio.

    Deliberadamente NO se usa `with ThreadPoolExecutor() as executor:`:
    salir de ese bloque llama a `shutdown(wait=True)`, que espera a que
    el hilo termine igual, anulando por completo el limite de tiempo que
    acabamos de imponer con `future.result(timeout=...)`. En su lugar se
    llama `shutdown(wait=False, cancel_futures=True)`, que no bloquea:
    si el servidor configurado nunca responde, el hilo queda corriendo
    en segundo plano (es una unica consulta DNS de corta duracion, no un
    recurso que haga falta liberar activamente) pero la funcion ya
    devolvio el control hace rato.
    """
    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(resolver.resolve, domain, record_type)
    try:
        return future.result(timeout=wall_clock)
    finally:
        executor.shutdown(wait=False, cancel_futures=True)


def resolve_domain(
    domain: str, scope_manager: ScopeManager, record_types: tuple[str, ...] = RECORD_TYPES,
    timeout: float = _PER_ATTEMPT_WALL_CLOCK_SECONDS,
) -> DnsLookupResult:
    decision = scope_manager.check_host(domain)
    if not decision.allowed:
        return DnsLookupResult(domain=domain, blocked_reason=f"Fuera de alcance: {decision.reason}")

    result = DnsLookupResult(domain=domain)

    system_resolver = dns.resolver.Resolver()
    system_resolver.timeout = timeout
    system_resolver.lifetime = timeout

    fallback_resolver = dns.resolver.Resolver(configure=False)
    fallback_resolver.nameservers = _FALLBACK_NAMESERVERS
    fallback_resolver.timeout = timeout
    fallback_resolver.lifetime = timeout

    # Si el resolver del sistema se cuelga/falla en el primer tipo de
    # registro que se consulta, lo mas probable es que tenga configurado
    # algun nameserver inalcanzable (una VPN, un sandbox): en vez de pagar
    # ese mismo timeout en cada uno de los 6 tipos de registro, se deja de
    # intentarlo para el resto de la consulta y se usa directo el
    # resolver de respaldo.
    system_resolver_unreliable = False

    for record_type in record_types:
        answer = None
        last_error: Exception | None = None
        resolvers_to_try = (fallback_resolver,) if system_resolver_unreliable else (system_resolver, fallback_resolver)

        for resolver in resolvers_to_try:
            try:
                answer = _query_with_hard_timeout(resolver, domain, record_type, timeout)
                last_error = None
                break
            except dns.resolver.NoAnswer:
                answer = []  # el dominio existe, simplemente no tiene este tipo de registro
                last_error = None
                break
            except dns.resolver.NXDOMAIN as exc:
                last_error = exc
                break  # NXDOMAIN es definitivo, no tiene sentido reintentar con otro resolver
            except (dns.exception.DNSException, FutureTimeoutError) as exc:
                last_error = exc
                if resolver is system_resolver:
                    system_resolver_unreliable = True
                continue  # probar el siguiente resolver (el de respaldo)

        if isinstance(answer, list):
            result.records[record_type] = answer
        elif answer is not None:
            result.records[record_type] = sorted(str(rdata).rstrip(".") for rdata in answer)
        elif isinstance(last_error, dns.resolver.NXDOMAIN):
            result.errors[record_type] = "El dominio no existe (NXDOMAIN)."
        elif last_error is not None:
            result.errors[record_type] = f"No se pudo resolver (incluso con resolvers de respaldo): {last_error}"

    return result
