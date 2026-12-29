import asyncio
import json
import runpy
from dataclasses import replace
from pathlib import Path
from unittest.mock import AsyncMock, Mock
from xml.etree import ElementTree

import pytest
from fakes import FakeChar, FakeClient, FakeService
from textual.containers import Horizontal
from textual.widgets import Log, Static, Tree

from harald import arm, ble, cli, explorer
from harald.errors import HaraldError
from harald.tui import Explorer


def visible_text(app):
    # Widget content can still exist below the bottom of the terminal.
    svg = ElementTree.fromstring(app.export_screenshot())
    return "\n".join(
        (element.text or "").replace("\xa0", " ")
        for element in svg.iterfind(".//{*}text")
    )


async def test_inspected_device_stays_visible_across_layouts():
    app = Explorer(demo=True)
    async with app.run_test(size=(100, 30)) as pilot:
        await app.workers.wait_for_complete()
        await pilot.press("down", "enter")
        await app.workers.wait_for_complete()
        for size in [(80, 15), (80, 14), (50, 20), (40, 12), (100, 30)]:
            await pilot.resize_terminal(*size)
            await pilot.pause()
            screen = visible_text(app)
            assert app.selected.address == "demo-02"
            assert "studio speaker" in screen and "demo-02" in screen
            assert "64%" in screen and "disconnected" in screen
            assert "read only" in screen
            assert app.query_one("#panel").size.height > 0
            if size[0] == 80:
                assert "battery service" in screen and "device information" in screen
                assert "0000180f" not in screen


async def test_inspector_keeps_status_in_view_when_scrolled():
    app = Explorer(demo=True)
    async with app.run_test(size=(80, 14)) as pilot:
        await app.workers.wait_for_complete()
        await pilot.press("enter")
        await app.workers.wait_for_complete()
        await pilot.press("tab", "enter", "end")
        await pilot.wait_for_animation()
        screen = visible_text(app)
        assert app.query_one("#panel").scroll_y > 0
        assert "battery service" in screen
        assert "demo-01" in screen and "87%" in screen and "disconnected" in screen
        await pilot.press("enter")
        await pilot.wait_for_animation()
        assert "0000180f-0000-1000-8000-00805f9b34fb" in visible_text(app)
        await pilot.resize_terminal(100, 30)
        await pilot.pause()
        assert "0000180f-0000-1000-8000-00805f9b34fb" in visible_text(app)


async def test_narrow_inspector_reveals_the_selected_service_uuid():
    app = Explorer(demo=True)
    battery = "0000180f-0000-1000-8000-00805f9b34fb"
    sensor = "0000181a-0000-1000-8000-00805f9b34fb"
    async with app.run_test(size=(80, 24)) as pilot:
        await app.workers.wait_for_complete()
        await pilot.pause()
        advertised = visible_text(app)
        assert "battery service" in advertised and battery not in advertised
        await pilot.press("enter")
        await app.workers.wait_for_complete()
        await pilot.pause()
        summary = visible_text(app)
        assert "environmental sensing" in summary and "battery service" in summary
        assert sensor not in summary and battery not in summary
        await pilot.press("tab", "down", "enter")
        expanded = visible_text(app)
        assert battery in expanded and sensor not in expanded
        assert "battery level" in expanded
        assert "00002a19-0000-1000-8000-00805f9b34fb" in expanded
        await pilot.press("c")
        assert app.clipboard == battery
        assert "clipboard" in visible_text(app)
        await pilot.press("r")
        await app.workers.wait_for_complete()
        assert battery in visible_text(app)
        await pilot.press("enter")
        assert battery not in visible_text(app)


async def test_changing_devices_clears_the_last_battery():
    app = Explorer(demo=True)
    async with app.run_test(size=(80, 14)) as pilot:
        await app.workers.wait_for_complete()
        await pilot.press("down", "enter")
        await app.workers.wait_for_complete()
        await pilot.press("down", "enter")
        await app.workers.wait_for_complete()
        await pilot.pause()
        screen = visible_text(app)
        assert "battery unavailable" in screen and "64%" not in screen
        assert "disconnected" in screen


async def test_long_scan_error_keeps_last_inspection_in_view(monkeypatch):
    device, snapshot = explorer.SAMPLES[0]
    error = HaraldError("scan failed", "a long troubleshooting hint " * 8)
    monkeypatch.setattr(ble, "scan", AsyncMock(side_effect=[[device], error]))
    monkeypatch.setattr(explorer, "inspect", AsyncMock(return_value=snapshot))
    app = Explorer()
    async with app.run_test(size=(40, 12)) as pilot:
        await app.workers.wait_for_complete()
        await pilot.press("enter")
        await app.workers.wait_for_complete()
        await pilot.press("r")
        await app.workers.wait_for_complete()
        await pilot.pause()
        screen = visible_text(app)
        assert "scan failed" in screen and "press r" in screen
        assert "demo-01" in screen and "87%" in screen and "disconnected" in screen


async def test_inspection_keeps_expanded_service_when_only_battery_changes(monkeypatch):
    device, snapshot = explorer.SAMPLES[0]
    monkeypatch.setattr(ble, "scan", AsyncMock(return_value=[device]))
    monkeypatch.setattr(
        explorer,
        "inspect",
        AsyncMock(side_effect=[snapshot, replace(snapshot, battery=86)]),
    )
    app = Explorer()
    async with app.run_test(size=(80, 24)) as pilot:
        await app.workers.wait_for_complete()
        await pilot.press("enter")
        await app.workers.wait_for_complete()
        await pilot.press("tab", "down", "enter", "tab", "enter")
        await app.workers.wait_for_complete()
        await pilot.pause()
        screen = visible_text(app)
        assert "86%" in screen and "87%" not in screen
        assert "battery level" in screen
        await pilot.press("tab", "c")
        assert app.clipboard == snapshot.services[1].uuid


async def test_long_properties_and_uuids_fit_the_inspector(monkeypatch):
    device, snapshot = explorer.SAMPLES[0]
    char = replace(
        snapshot.services[0].chars[0],
        properties=["read", "notify", "indicate", "write-without-response"],
    )
    service = replace(snapshot.services[0], chars=[char])
    monkeypatch.setattr(ble, "scan", AsyncMock(return_value=[device]))
    monkeypatch.setattr(
        explorer, "inspect", AsyncMock(return_value=explorer.Snapshot([service]))
    )
    app = Explorer()
    async with app.run_test(size=(50, 24)) as pilot:
        await app.workers.wait_for_complete()
        await pilot.press("enter")
        await app.workers.wait_for_complete()
        await pilot.press("tab", "enter")
        for size in [(50, 24), (90, 24), (40, 24)]:
            await pilot.resize_terminal(*size)
            await pilot.pause()
            screen = visible_text(app)
            assert all(prop in screen for prop in char.properties)
            assert char.uuid in screen and service.uuid in screen
            assert not app.query_one("#panel").show_horizontal_scrollbar


async def test_custom_service_and_empty_battery(monkeypatch):
    uuid = "ffba0001-aadd-11ee-b9d1-0242ac120002"
    address = "10101010-1010-1010-1010-101010101010"
    device = replace(
        explorer.SAMPLES[0][0], address=address, name="a" * 100, service_uuids=[uuid]
    )
    snapshot = explorer.Snapshot([ble.ServiceInfo(uuid, [])], battery=0)
    monkeypatch.setattr(ble, "scan", AsyncMock(return_value=[device]))
    monkeypatch.setattr(explorer, "inspect", AsyncMock(return_value=snapshot))
    app = Explorer()
    async with app.run_test(size=(50, 14)) as pilot:
        await app.workers.wait_for_complete()
        await pilot.press("enter")
        await app.workers.wait_for_complete()
        await pilot.pause()
        screen = visible_text(app)
        assert "0%" in screen and "disconnected" in screen
        assert "ffba0001" in screen and uuid not in screen
        await pilot.press("tab", "enter")
        for size in [(50, 14), (40, 12)]:
            await pilot.resize_terminal(*size)
            await pilot.pause()
            screen = visible_text(app)
            assert uuid in screen and address in screen
            assert "disconnected" in screen and "0%" in screen


def test_offline_cli(monkeypatch, capsys):
    scan = AsyncMock()
    monkeypatch.setattr(ble, "scan", scan)
    assert cli.main(["doctor", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[-1]["status"] == "skip"
    assert cli.main(["demo", "--plain"]) == 0
    out = capsys.readouterr().out
    assert "dBm" in out
    assert out.replace("dBm", "").islower()
    assert "greenhouse" in out and "87%" in out
    scan.assert_not_called()
    scan.side_effect = OSError("offline")
    assert cli.main(["doctor", "--scan"]) == 1
    assert "offline" in capsys.readouterr().out
    scan.assert_awaited_once_with(3)


async def test_walkthrough(monkeypatch, harald_home):
    scan = AsyncMock()
    session = Mock()
    monkeypatch.setattr(ble, "scan", scan)
    monkeypatch.setattr(ble, "Session", session)
    app = Explorer(demo=True)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        await pilot.press("down", "enter")
        await app.workers.wait_for_complete()
        for widget in ("brand", "guide", "name", "grant", "status"):
            assert str(app.query_one(f"#{widget}", Static).content).islower()
        assert app.snapshots["demo-02"].battery == 64
        assert "64%" in str(app.query_one("#status", Static).content)
        await pilot.resize_terminal(58, 21)
        await pilot.press("a", "r")
        await app.workers.wait_for_complete()
        assert app.auto and app.selected.address == "demo-02"
        assert app.selected.rssi == -63
        assert app.query_one("#panel").size.height > 0
    scan.assert_not_called()
    session.assert_not_called()
    assert not list(harald_home.iterdir())


async def test_small_terminals():
    app = Explorer(demo=True)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        await app.workers.wait_for_complete()
        await pilot.press("down", "enter")
        await app.workers.wait_for_complete()
        brand = app.query_one("#brand", Static)
        panel = app.query_one("#panel", Tree)
        # At 80 cols the layout stacks, so a full UUID line fits the inspector
        # instead of wrapping mid-UUID beside the device list.
        assert "narrow" in app.query_one(Horizontal).classes
        assert len(str(brand.content)) <= brand.size.width
        assert panel.size.height > 0
        assert not app.query_one(Log).display
        await pilot.press("tab")
        assert app.focused is panel
        await pilot.press("enter")
        battery = "0000180f-0000-1000-8000-00805f9b34fb"
        assert battery in visible_text(app)
        await pilot.press("tab")
        assert app.focused.id == "nearby"
        for width, height in [(58, 21), (50, 20)]:
            await pilot.resize_terminal(width, height)
            await pilot.pause()
            assert len(str(brand.content)) <= brand.size.width
            assert battery in visible_text(app)
            assert panel.size.height > 0
            assert app.selected.address == "demo-02"
        await pilot.press("tab")
        assert app.focused is panel
        await pilot.press("q")
        await pilot.pause()
        assert not app.is_running


async def test_tab_skips_activity_log_at_wide_size():
    app = Explorer(demo=True)
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        await app.workers.wait_for_complete()
        assert app.query_one(Log).display
        await pilot.press("tab")
        assert app.focused.id == "panel"
        await pilot.press("tab")
        # The visible activity log is not a Tab stop.
        assert app.focused.id == "nearby"


async def test_scan_failure_and_retry(monkeypatch):
    scan = AsyncMock(side_effect=[OSError("radio off"), [explorer.SAMPLES[0][0]], []])
    monkeypatch.setattr(ble, "scan", scan)
    app = Explorer()
    async with app.run_test() as pilot:
        await app.workers.wait_for_complete()
        assert "radio off" in str(app.query_one("#guide", Static).content)
        arm.arm("demo-01", writes=2)
        await pilot.press("r")
        await app.workers.wait_for_complete()
        assert "2 writes" in str(app.query_one("#grant", Static).content)
        await pilot.press("r")
        await app.workers.wait_for_complete()
        assert app.selected is None


@pytest.mark.parametrize(
    "data,expected",
    [(b"\x00", 0), (b"\x64", 100), (b"\xff", None), (b"", None), (None, None)],
)
async def test_inspection_closes(monkeypatch, data, expected):
    FakeClient.reset(
        services=[
            FakeService(
                arm.normalize_uuid("180f"), [FakeChar(explorer.BATTERY, 1, ["read"])]
            )
        ],
        reads={explorer.BATTERY: data} if data is not None else {},
    )
    session = ble.Session("abc", client_cls=FakeClient)
    monkeypatch.setattr(ble, "Session", lambda _: session)
    snapshot = await explorer.inspect("abc")
    assert snapshot.battery == expected
    assert not session._client.connected and not FakeClient.writes


async def test_cancel_during_services(monkeypatch):
    session = AsyncMock()
    started = asyncio.Event()

    async def block():
        started.set()
        await asyncio.Event().wait()

    session.services.side_effect = block
    monkeypatch.setattr(ble, "Session", lambda _: session)
    task = asyncio.create_task(explorer.inspect("abc"))
    await asyncio.wait_for(started.wait(), 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    session.close.assert_awaited_once()


def test_environmental_formats():
    driver = runpy.run_path(
        str(Path(__file__).parents[1] / "devices/environmental-sensor/driver.py")
    )
    decode = driver["decode"]
    temp, humidity = driver["TEMPERATURE"], driver["HUMIDITY"]
    assert decode(temp, bytes.fromhex("6608")) == "temperature 21.50 °C"
    assert decode(temp, bytes.fromhex("38ff")) == "temperature -2.00 °C"
    assert decode(humidity, bytes.fromhex("9411")) == "humidity 45.00%"
    assert decode(temp, b"\x00\x80") is None
    assert decode(humidity, b"\xff\xff") is None
    assert decode(temp, b"") is None
