"""Genera las combinaciones de valores a probar segun el modo de ataque
(logica pura, sin red): sniper, pitchfork o cluster_bomb, igual que en
las herramientas profesionales de referencia.

- sniper: una posicion a la vez recorre su lista de payloads; las demas
  posiciones quedan en su valor original. Es el modo mas comun para
  "probar cada parametro con esta lista de valores".
- pitchfork: todas las posiciones avanzan en paralelo, indice a indice
  (requiere una lista de payloads por posicion; se usa la mas corta).
- cluster_bomb: producto cartesiano completo de todas las listas de
  payloads. Crece muy rapido (N1 x N2 x ... x Nk), por eso el motor
  (engine.py) siempre aplica un limite duro de solicitudes totales.
"""
from __future__ import annotations

import itertools
from dataclasses import dataclass
from typing import Iterator

from vulnforge.core.scanner.active.injection_points import InjectionPoint

ATTACK_MODES = ("sniper", "pitchfork", "cluster_bomb")


@dataclass
class IntruderPosition:
    injection_point: InjectionPoint
    payloads: list[str]

    @property
    def point_name(self) -> str:
        return self.injection_point.name

    @property
    def baseline_value(self) -> str:
        return self.injection_point.original_value


def generate_sniper(positions: list[IntruderPosition]) -> Iterator[dict[str, str]]:
    for position in positions:
        for payload in position.payloads:
            values = {p.point_name: p.baseline_value for p in positions}
            values[position.point_name] = payload
            yield values


def generate_pitchfork(positions: list[IntruderPosition]) -> Iterator[dict[str, str]]:
    if not positions:
        return
    length = min(len(p.payloads) for p in positions)
    for index in range(length):
        yield {p.point_name: p.payloads[index] for p in positions}


def generate_cluster_bomb(positions: list[IntruderPosition]) -> Iterator[dict[str, str]]:
    if not positions:
        return
    names = [p.point_name for p in positions]
    for combo in itertools.product(*(p.payloads for p in positions)):
        yield dict(zip(names, combo))


_GENERATORS = {
    "sniper": generate_sniper,
    "pitchfork": generate_pitchfork,
    "cluster_bomb": generate_cluster_bomb,
}


def generate_attack(positions: list[IntruderPosition], mode: str) -> Iterator[dict[str, str]]:
    generator = _GENERATORS.get(mode)
    if generator is None:
        raise ValueError(f"Modo de ataque desconocido: {mode!r}. Use uno de {ATTACK_MODES}.")
    yield from generator(positions)


def estimate_total_requests(positions: list[IntruderPosition], mode: str) -> int:
    if not positions:
        return 0
    if mode == "sniper":
        return sum(len(p.payloads) for p in positions)
    if mode == "pitchfork":
        return min((len(p.payloads) for p in positions), default=0)
    if mode == "cluster_bomb":
        total = 1
        for position in positions:
            total *= len(position.payloads)
        return total
    raise ValueError(f"Modo de ataque desconocido: {mode!r}. Use uno de {ATTACK_MODES}.")
