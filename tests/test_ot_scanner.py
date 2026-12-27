"""The OT scanner must name each port after the protocol that uses it."""

from __future__ import annotations

import asyncio

import pytest

from clearwing.scanning import ot_scanner
from clearwing.scanning.ot_scanner import OT_PORTS, OTScanner


@pytest.mark.parametrize(
    ("port", "protocol"),
    [
        (502, "Modbus"),
        (102, "S7"),
        (102, "IEC 61850"),
        (20000, "DNP3"),
        (44818, "EtherNet/IP"),
        (47808, "BACnet"),
        (1911, "Niagara Fox"),
    ],
)
def test_port_is_labelled_with_its_protocol(port, protocol):
    assert protocol in OT_PORTS[port]


def test_no_label_is_attached_to_the_wrong_port():
    assert "IEC 61850" not in OT_PORTS[44818]
    assert "EtherNet/IP" not in OT_PORTS[47808]
    assert "DNP3" not in OT_PORTS[1911]


def test_scan_reports_an_open_port_with_its_label(monkeypatch):
    async def run() -> list[dict]:
        server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        open_port = server.sockets[0].getsockname()[1]
        monkeypatch.setattr(ot_scanner, "OT_PORTS", {open_port: OT_PORTS[44818]})
        async with server:
            return await OTScanner().scan_ot("127.0.0.1")

    results = asyncio.run(run())

    assert len(results) == 1
    assert results[0]["service"] == "EtherNet/IP (CIP)"
    assert results[0]["state"] == "open"
    assert results[0]["is_ot"] is True
