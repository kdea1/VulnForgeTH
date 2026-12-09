"""Pruebas del Collaborator local (core.collaborator.server): HTTP y
DNS REALES (un socket de verdad en loopback, no un mock), confirmando
que una interaccion real llega y queda correlacionada por el
identificador del payload.
"""
from __future__ import annotations

import socket
import time

import dns.message
import dns.rdatatype
import httpx
import pytest

from vulnforge.core.collaborator.server import LocalCollaboratorServer


@pytest.fixture
def collaborator():
    server = LocalCollaboratorServer(bind_host="127.0.0.1")
    yield server
    server.stop()


def test_new_payload_generates_unique_identifiers(collaborator):
    a = collaborator.new_payload()
    b = collaborator.new_payload()
    assert a != b
    assert len(a) >= 10


def test_http_interaction_is_recorded_with_correct_identifier(collaborator):
    collaborator.start_http(port=0)
    payload_id = collaborator.new_payload()

    response = httpx.get(f"http://127.0.0.1:{collaborator.http_port}/{payload_id}/probe", timeout=5)
    assert response.status_code == 200

    deadline = time.time() + 2
    while not collaborator.list_interactions(payload_id) and time.time() < deadline:
        time.sleep(0.02)

    hits = collaborator.list_interactions(payload_id)
    assert len(hits) == 1
    assert hits[0].kind == "http"
    assert hits[0].source == "127.0.0.1"
    assert payload_id in hits[0].detail


def test_http_interactions_for_different_payloads_do_not_mix(collaborator):
    collaborator.start_http(port=0)
    id_a = collaborator.new_payload()
    id_b = collaborator.new_payload()

    httpx.get(f"http://127.0.0.1:{collaborator.http_port}/{id_a}", timeout=5)
    httpx.get(f"http://127.0.0.1:{collaborator.http_port}/{id_b}", timeout=5)

    deadline = time.time() + 2
    while len(collaborator.list_interactions()) < 2 and time.time() < deadline:
        time.sleep(0.02)

    assert len(collaborator.list_interactions(id_a)) == 1
    assert len(collaborator.list_interactions(id_b)) == 1


def test_dns_interaction_is_recorded_via_a_real_udp_query(collaborator):
    collaborator.start_dns(port=0)
    assert collaborator.dns_port is not None
    payload_id = collaborator.new_payload()
    qname = f"{payload_id}.collab.local."

    query = dns.message.make_query(qname, dns.rdatatype.A)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.sendto(query.to_wire(), ("127.0.0.1", collaborator.dns_port))
        raw_response, _ = sock.recvfrom(512)

    response = dns.message.from_wire(raw_response)
    assert response.answer  # el servidor respondio con una respuesta A real

    hits = collaborator.list_interactions(payload_id)
    assert len(hits) == 1
    assert hits[0].kind == "dns"
    assert qname.rstrip(".") in hits[0].detail


def test_stop_releases_both_ports(collaborator):
    collaborator.start_http(port=0)
    collaborator.start_dns(port=0)
    assert collaborator.http_port is not None
    assert collaborator.dns_port is not None
    collaborator.stop()
    assert collaborator.http_port is None
    assert collaborator.dns_port is None
