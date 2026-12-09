"""Busqueda difusa para la paleta de comandos (Ctrl+K).

Las letras de la consulta tienen que aparecer EN ORDEN dentro del texto,
pero no necesariamente juntas ("vlns" encuentra "Vulnerabilidades").
El puntaje premia lo que una persona espera ver primero: coincidencias al
inicio de una palabra, letras consecutivas y que el texto empiece con la
consulta. No distingue mayusculas ni acentos ("autenticacion" encuentra
"Autenticación").
"""
from __future__ import annotations

import unicodedata


def _normalize(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text.lower())
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


def fuzzy_score(query: str, text: str) -> int | None:
    """Puntaje (mayor = mejor) o None si `query` no aparece en `text`."""
    q = _normalize(query).replace(" ", "")
    t = _normalize(text)
    if not q:
        return 0

    # Si la consulta aparece TAL CUAL (seguida) gana siempre a una
    # coincidencia de letras sueltas. Sin esto, la busqueda letra a letra
    # toma la PRIMERA aparicion: "inform" en "Ir a Informes" agarraba la
    # "i" de "Ir" y quedaba por debajo de textos peores.
    index = t.find(q)
    if index >= 0:
        at_word_start = index == 0 or not t[index - 1].isalnum()
        return 1000 + (20 if at_word_start else 0) - len(t) // 10

    score = 0
    pos = 0
    previous_match = -2
    for ch in q:
        found = t.find(ch, pos)
        if found < 0:
            return None
        score += 1
        if found == previous_match + 1:
            score += 5  # letras seguidas
        if found == 0 or not t[found - 1].isalnum():
            score += 8  # inicio de palabra
        previous_match = found
        pos = found + 1

    if t.startswith(q):
        score += 15
    elif q in t:
        score += 8
    score -= len(t) // 10  # a igualdad, los textos mas cortos van primero
    return score


def rank(query: str, items: list, key=lambda x: x) -> list:
    """Devuelve los `items` que coinciden, ordenados por puntaje."""
    scored = []
    for index, item in enumerate(items):
        s = fuzzy_score(query, key(item))
        if s is not None:
            scored.append((s, -index, item))  # empate: se respeta el orden original
    scored.sort(key=lambda x: (x[0], x[1]), reverse=True)
    return [item for _s, _i, item in scored]
