"""Pruebas del generador de combinaciones (sniper/pitchfork/cluster_bomb),
logica pura sin red."""
from __future__ import annotations

import pytest

from vulnforge.core.intruder.attack_generator import (
    IntruderPosition,
    estimate_total_requests,
    generate_attack,
)
from vulnforge.core.scanner.active.injection_points import InjectionPoint


def _position(name, baseline, payloads):
    return IntruderPosition(
        injection_point=InjectionPoint(name=name, location="query", original_value=baseline),
        payloads=payloads,
    )


def test_sniper_keeps_other_positions_at_baseline():
    positions = [_position("a", "1", ["X", "Y"]), _position("b", "2", ["Z"])]
    combos = list(generate_attack(positions, "sniper"))
    # 2 payloads para 'a' + 1 payload para 'b' = 3 combinaciones
    assert len(combos) == 3
    assert {"a": "X", "b": "2"} in combos
    assert {"a": "Y", "b": "2"} in combos
    assert {"a": "1", "b": "Z"} in combos


def test_pitchfork_advances_in_lockstep():
    positions = [_position("a", "1", ["X1", "X2", "X3"]), _position("b", "2", ["Y1", "Y2"])]
    combos = list(generate_attack(positions, "pitchfork"))
    # se usa la lista mas corta (2)
    assert combos == [{"a": "X1", "b": "Y1"}, {"a": "X2", "b": "Y2"}]


def test_cluster_bomb_is_full_cartesian_product():
    positions = [_position("a", "1", ["X1", "X2"]), _position("b", "2", ["Y1", "Y2", "Y3"])]
    combos = list(generate_attack(positions, "cluster_bomb"))
    assert len(combos) == 6
    assert {"a": "X1", "b": "Y1"} in combos
    assert {"a": "X2", "b": "Y3"} in combos


def test_estimate_total_requests_matches_actual_count():
    positions = [_position("a", "1", ["X1", "X2"]), _position("b", "2", ["Y1", "Y2", "Y3"])]
    for mode in ("sniper", "pitchfork", "cluster_bomb"):
        combos = list(generate_attack(positions, mode))
        assert estimate_total_requests(positions, mode) == len(combos)


def test_unknown_mode_raises_value_error():
    positions = [_position("a", "1", ["X"])]
    with pytest.raises(ValueError):
        list(generate_attack(positions, "modo-inventado"))
    with pytest.raises(ValueError):
        estimate_total_requests(positions, "modo-inventado")


def test_empty_positions_yield_nothing():
    assert list(generate_attack([], "sniper")) == []
    assert list(generate_attack([], "cluster_bomb")) == []
    assert estimate_total_requests([], "sniper") == 0
