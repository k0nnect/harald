"""Read-only snapshots shared by the interactive and plain-text explorers."""

from __future__ import annotations

import asyncio
import contextlib
from dataclasses import dataclass

from bleak.uuids import uuidstr_to_str

from harald import arm, ble

BATTERY = arm.normalize_uuid("2a19")


@dataclass
class Snapshot:
    services: list[ble.ServiceInfo]
    battery: int | None = None

    def lines(self):
        if self.battery is not None:
            yield f"battery   {self.battery}%"
        for service in self.services:
            yield ""
            yield uuidstr_to_str(service.uuid).lower()
            yield service.uuid
            for char in service.chars:
                yield f"  {char.handle:04x}  {uuidstr_to_str(char.uuid).lower()}"
                yield f"    {', '.join(char.properties)}"
                yield f"    {char.uuid}"


def sample(name, number, signal, battery, profiles):
    services = []
    for i, (service, chars) in enumerate(profiles):
        services.append(
            ble.ServiceInfo(
                arm.normalize_uuid(service),
                [
                    ble.CharInfo(arm.normalize_uuid(char), 16 * (i + 1) + j, ["read"])
                    for j, char in enumerate(chars, 1)
                ],
            )
        )
    info = ble.DeviceInfo(
        f"demo-{number:02}", name, signal, [s.uuid for s in services], {}
    )
    return info, Snapshot(services, battery)


SAMPLES = [
    sample("greenhouse", 1, -42, 87, [("181a", ["2a6e", "2a6f"]), ("180f", ["2a19"])]),
    sample("studio speaker", 2, -59, 64, [("180f", ["2a19"]), ("180a", ["2a29"])]),
    sample("hall light", 3, -78, None, [("180a", ["2a24", "2a26"])]),
]


def plain_demo():
    print("harald  /  offline demo  /  simulated devices, no radio access")
    for device, snapshot in SAMPLES:
        print(f"\n{device.name}   {device.rssi} dBm   read only")
        print("\n".join(snapshot.lines()))
    print("\nrun harald demo in a terminal to explore. use harald tui for live ble.")
    return 0


async def inspect(address: str) -> Snapshot:
    session = ble.Session(address)
    try:
        async with asyncio.timeout(20):
            await session.connect()
            snapshot = Snapshot(await session.services())
            if any(
                c.uuid == BATTERY and "read" in c.properties
                for s in snapshot.services
                for c in s.chars
            ):
                with contextlib.suppress(*ble.CLEANUP_ERRORS):
                    value = await asyncio.wait_for(session.read(BATTERY), 4)
                    if len(value) == 1 and value[0] <= 100:
                        snapshot.battery = value[0]
            return snapshot
    finally:
        with contextlib.suppress(*ble.CLEANUP_ERRORS):
            await asyncio.wait_for(session.close(), 5)
