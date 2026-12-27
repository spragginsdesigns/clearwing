import asyncio
from typing import Any

# Labels follow the IANA port registry where a port is registered there
# (502, 102, 20000, 44818, 47808). 1911 is unregistered; it is the default
# port of Tridium's Niagara Fox protocol. IEC 61850 MMS has no port of its
# own: it runs over ISO-TSAP on 102, the same port Siemens S7 uses.
# BACnet/IP normally answers on UDP 47808. This scanner only makes TCP
# connections, so it reports 47808 only for devices that also listen on TCP.
OT_PORTS = {
    502: "Modbus TCP",
    102: "ISO-TSAP (Siemens S7, IEC 61850 MMS)",
    20000: "DNP3",
    44818: "EtherNet/IP (CIP)",
    47808: "BACnet/IP",
    1911: "Niagara Fox",
}


class OTScanner:
    """Kinetic/Operational Technology (OT) & ICS Scanner."""

    def __init__(self):
        self.timeout = 2

    async def scan_ot(self, target: str, threads: int = 10) -> list[dict[str, Any]]:
        """Scan a target for common Industrial Control Systems (ICS) / OT ports."""
        open_ports = []
        semaphore = asyncio.Semaphore(threads)

        async def check_port(port: int, service_name: str) -> None:
            async with semaphore:
                try:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(target, port), timeout=self.timeout
                    )
                    writer.close()
                    await writer.wait_closed()

                    open_ports.append(
                        {
                            "port": port,
                            "protocol": "tcp",
                            "state": "open",
                            "service": service_name,
                            "is_ot": True,
                        }
                    )
                except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
                    pass

        tasks = [check_port(port, name) for port, name in OT_PORTS.items()]
        await asyncio.gather(*tasks)

        return sorted(open_ports, key=lambda x: x["port"])
