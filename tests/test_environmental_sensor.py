"""Offline checks for the environmental-sensor driver (issue #1).

These cover the standard BLE decoding (service 181a, temperature 2a6e,
humidity 2a6f) with synthetic values and a fake GATT client. They do not
verify a physical sensor: that still needs a report comparing
`harald drive environmental-sensor <address>` with the sensor display,
with model, os and firmware if known and no addresses or raw captures.
"""

import importlib.util
import sys
from pathlib import Path

import pytest
from fakes import FakeChar, FakeService

DRIVER = (
    Path(__file__).resolve().parents[1]
    / "devices"
    / "environmental-sensor"
    / "driver.py"
)


def _load():
    spec = importlib.util.spec_from_file_location("environmental_driver", DRIVER)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


drv = _load()


def test_uuids_are_the_standard_ones():
    assert drv.SERVICE == "0000181a-0000-1000-8000-00805f9b34fb"
    assert drv.TEMPERATURE == "00002a6e-0000-1000-8000-00805f9b34fb"
    assert drv.HUMIDITY == "00002a6f-0000-1000-8000-00805f9b34fb"
    assert drv.ADDRESS_HINT == ""


@pytest.mark.parametrize(
    ("uuid_name", "raw_hex", "expected"),
    [
        ("TEMPERATURE", "6608", "temperature 21.50 °C"),
        ("TEMPERATURE", "38ff", "temperature -2.00 °C"),
        ("TEMPERATURE", "0000", "temperature 0.00 °C"),
        ("TEMPERATURE", "4d95", "temperature -273.15 °C"),
        ("TEMPERATURE", "ff7f", "temperature 327.67 °C"),
        ("HUMIDITY", "9411", "humidity 45.00%"),
        ("HUMIDITY", "0000", "humidity 0.00%"),
        ("HUMIDITY", "1027", "humidity 100.00%"),
    ],
)
def test_decode_valid_values(uuid_name, raw_hex, expected):
    assert drv.decode(getattr(drv, uuid_name), bytes.fromhex(raw_hex)) == expected


@pytest.mark.parametrize(
    ("uuid_name", "raw"),
    [
        ("TEMPERATURE", bytes.fromhex("0080")),  # 0x8000: unknown temperature
        ("TEMPERATURE", bytes.fromhex("4c95")),  # -273.16 °C: below absolute zero
        ("HUMIDITY", bytes.fromhex("ffff")),  # 0xffff: unknown humidity
        ("HUMIDITY", bytes.fromhex("1127")),  # 100.01%: above the physical range
        ("TEMPERATURE", b""),
        ("TEMPERATURE", b"\x66"),
        ("TEMPERATURE", bytes.fromhex("660800")),
        ("HUMIDITY", bytes.fromhex("941100")),
    ],
)
def test_decode_rejects_unknown_out_of_range_and_malformed(uuid_name, raw):
    assert drv.decode(getattr(drv, uuid_name), raw) is None


def test_decode_ignores_other_characteristics():
    pressure = "00002a6d-0000-1000-8000-00805f9b34fb"
    assert drv.decode(pressure, bytes.fromhex("6608")) is None
    assert drv.decode(drv.SERVICE, bytes.fromhex("6608")) is None


class FakeEnvClient:
    """A stand-in for BleakClient serving fixed 181a characteristics."""

    def __init__(self, address):
        self.address = address
        self.read_handles = []
        self.writes = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    @property
    def services(self):
        return [
            # a temperature characteristic outside 181a must be ignored
            FakeService(
                "0000180f-0000-1000-8000-00805f9b34fb",
                [
                    FakeChar(drv.TEMPERATURE, 0x0010, ["read"]),
                ],
            ),
            FakeService(
                drv.SERVICE,
                [
                    FakeChar(drv.TEMPERATURE, 0x0021, ["read", "notify"]),
                    FakeChar(drv.HUMIDITY, 0x0023, ["read"]),
                    # notify-only and unsupported characteristics are not read
                    FakeChar(drv.HUMIDITY, 0x0025, ["notify"]),
                    FakeChar("00002a6d-0000-1000-8000-00805f9b34fb", 0x0027, ["read"]),
                ],
            ),
        ]

    async def read_gatt_char(self, char):
        self.read_handles.append(char.handle)
        return bytearray(
            {
                0x0010: bytes.fromhex("1027"),
                0x0021: bytes.fromhex("6608"),
                0x0023: bytes.fromhex("9411"),
            }[char.handle]
        )

    async def write_gatt_char(self, char, data, **kwargs):
        self.writes.append((char, bytes(data)))


async def test_read_reads_only_readable_181a_values(monkeypatch):
    seen = {}

    def fake_client(address):
        seen["address"] = address
        seen["client"] = FakeEnvClient(address)
        return seen["client"]

    monkeypatch.setattr(drv, "BleakClient", fake_client)
    readings = await drv.read("AA:BB:CC:DD:EE:FF")
    assert readings == [
        "0x0021  temperature 21.50 °C",
        "0x0023  humidity 45.00%",
    ]
    assert seen["address"] == "AA:BB:CC:DD:EE:FF"
    assert seen["client"].read_handles == [0x0021, 0x0023]
    assert seen["client"].writes == []


async def test_read_drops_unknown_and_malformed_values(monkeypatch):
    class EmptyClient(FakeEnvClient):
        async def read_gatt_char(self, char):
            self.read_handles.append(char.handle)
            return bytearray(
                bytes.fromhex("0080") if char.uuid == drv.TEMPERATURE else b"\x94"
            )

    monkeypatch.setattr(drv, "BleakClient", EmptyClient)
    assert await drv.read("AA:BB:CC:DD:EE:FF") == []


def test_main_prints_readings(monkeypatch, capsys):
    async def fake_read(address):
        assert address == "AA:BB:CC:DD:EE:FF"
        return ["0x0021  temperature 21.50 °C", "0x0023  humidity 45.00%"]

    monkeypatch.setattr(drv, "read", fake_read)
    monkeypatch.setattr(sys, "argv", ["driver.py", "AA:BB:CC:DD:EE:FF"])
    drv.main()
    assert capsys.readouterr().out == (
        "0x0021  temperature 21.50 °C\n0x0023  humidity 45.00%\n"
    )


def test_main_rejects_a_sensor_with_no_readable_values(monkeypatch, capsys):
    async def fake_read(address):
        return []

    monkeypatch.setattr(drv, "read", fake_read)
    monkeypatch.setattr(sys, "argv", ["driver.py", "AA:BB:CC:DD:EE:FF"])
    with pytest.raises(SystemExit) as exc:
        drv.main()
    assert exc.value.code == 2
    assert "no readable standard temperature or humidity values" in (
        capsys.readouterr().err
    )
