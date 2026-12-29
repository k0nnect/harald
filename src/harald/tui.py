"""A keyboard-first, read-only BLE explorer."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import datetime
from textwrap import wrap

from bleak.uuids import uuidstr_to_str
from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Footer, Log, OptionList, Static, Tree

from harald import arm, ble, explorer
from harald.errors import HaraldError


def clean(value):
    return "".join(c if c.isprintable() else " " for c in value)


def label(device):
    strength = max(1, min(5, (100 + device.rssi) // 10))
    return Text.assemble(
        (clean(device.name or "unnamed")[:18].ljust(19), "bold"),
        ("▮" * strength + "·" * (5 - strength), "#d69f72"),
        f" {device.rssi:>4}",
    )


def uuid_label(uuid):
    try:
        name = uuidstr_to_str(uuid).lower()
    except ValueError:
        return clean(uuid)
    if name in ("unknown", "vendor specific"):
        return f"{name} · {clean(uuid[:8])}…{clean(uuid[-4:])}"
    return name


class Services(Tree[str]):
    BINDINGS = [("c", "app.copy_uuid", "copy uuid")]  # noqa: RUF012
    browsed = False

    def on_focus(self):
        self.browsed = True

    def on_tree_node_expanded(self, event):
        # Expanding the last visible row would otherwise hide its UUID below it.
        if event.node.children:
            self.call_after_refresh(
                self.scroll_to_node, event.node.children[0], animate=False
            )

    def populate(self, services, *, expanded):
        self.browsed = self.has_focus
        self.cursor_line = -1
        self.clear()
        if not services:
            self.root.add_leaf("no services listed")
        for service in services:
            branch = self.root.add(
                Text(uuid_label(service.uuid), style="bold"),
                service.uuid,
                expand=expanded,
            )
            branch.add_leaf(Text(clean(service.uuid), style="#afa999"), service.uuid)
            for char in service.chars:
                # Tree rows don't wrap. Keep each line within one UUID's width.
                label = f"{char.handle:04x}  {uuid_label(char.uuid)}"
                if char.properties:
                    label += "  ·  " + ", ".join(char.properties)
                for line in wrap(label, width=36, break_on_hyphens=False):
                    branch.add_leaf(Text(line), char.uuid)
                branch.add_leaf(Text(clean(char.uuid), style="#afa999"), char.uuid)
        self.cursor_line = 0
        self.scroll_home(animate=False)


DEVICE_GUIDE = "↑↓ choose  enter inspect  tab browse"
SERVICE_GUIDE = "↑↓ move  enter toggle  tab devices"


class Explorer(App):
    TITLE = "harald"
    ENABLE_COMMAND_PALETTE = False
    CSS = """
    Screen { background: #1b1b1a; color: #f4ecd9; }
    #brand { background: #c8102e; color: #ffffff; text-style: bold; padding: 0 1; height: 1; }
    #guide { height: auto; max-height: 3; color: #dec7a4; padding: 1 2 0 2; }
    Horizontal { padding: 0 1; }
    Horizontal.narrow { layout: vertical; }
    OptionList, #inspector, Log {
        border: round #57534b; border-title-color: #dec7a4;
        background: #1b1b1a; color: #f4ecd9; padding: 0 1;
        scrollbar-size: 1 1;
    }
    OptionList { width: 37; height: 1fr; }
    .narrow OptionList { width: 1fr; height: 5; }
    .short #guide { max-height: 2; padding: 0 2; }
    .short .narrow OptionList { height: 3; }
    .tiny .narrow OptionList { height: 1; border: none; }
    .compact Horizontal { padding: 0; }
    #inspector { overflow: hidden; }
    OptionList:focus, #inspector:focus-within { border: round #da3044; }
    .compact #inspector { padding: 0; border-left: none; border-right: none; }
    OptionList:focus > .option-list--option-highlighted, Tree:focus > .tree--cursor {
        background: #a70d27; color: white;
    }
    Tree { background: #1b1b1a; color: #f4ecd9; scrollbar-size: 1 1; overflow-x: hidden; }
    Tree > .tree--cursor { background: transparent; }
    Tree > .tree--guides { color: #787266; }
    #inspector Static { height: 1; text-wrap: nowrap; text-overflow: ellipsis; }
    #inspector #name {
        height: auto; max-height: 2; text-wrap: wrap; color: #f4ecd9; text-style: bold;
    }
    #status { color: #dec7a4; }
    #grant { color: #e2b479; }
    #events { height: 6; margin: 0 1; }
    Footer { background: #2b2b2b; }
    """
    BINDINGS = [  # noqa: RUF012 - Textual declares a class-level list
        ("r", "refresh_devices", "refresh"),
        ("a", "auto", "auto"),
        ("q", "quit", "quit"),
    ]

    def __init__(self, demo=False):
        super().__init__()
        self.demo = demo
        self.devices = []
        self.snapshots = {}
        self.busy = False
        self.auto = False
        self.round = 0
        self._narrow = False
        self._displayed = None
        self.inspecting = None
        self.notice = None

    def brand_text(self, narrow=False):
        if narrow:
            mode = "offline demo" if self.demo else "live ble"
            return f" harald  /  {mode}  /  read only"
        mode = "offline demo   /   simulated" if self.demo else "live ble"
        return f"  h a r a l d     /     {mode}     /     read only"

    def compose(self) -> ComposeResult:
        yield Static(self.brand_text(), id="brand")
        yield Static(DEVICE_GUIDE, id="guide")
        with Horizontal():
            yield OptionList(id="nearby")
            with Vertical(id="inspector"):
                yield Static(id="name", markup=False)
                yield Static(id="status", markup=False)
                yield Static(id="grant", markup=False)
                self.services = Services("services", id="panel")
                self.services.show_root = False
                self.services.guide_depth = 2
                yield self.services
        events = Log(id="events", max_lines=100, highlight=False)
        # Read-only activity feed: keep it out of the Tab cycle so Tab goes
        # straight between the device list and the inspector.
        events.can_focus = False
        yield events
        yield Footer()

    def on_mount(self):
        self.nearby = self.query_one(OptionList)
        self.nearby.border_title = " nearby · dBm "
        self.query_one("#inspector").border_title = " inspector "
        self.query_one(Log).border_title = " activity "
        self.nearby.focus()
        self.set_interval(8, self.tick_scan)
        if not self.demo:
            self.set_interval(3, self.show_grant)
        self.action_refresh_devices()

    def on_resize(self, event):
        # Side by side, the inspector gets what is left of the fixed-width
        # device list, which is too narrow for a full UUID line at 80 cols.
        # Stack below 90 cols so the inspector gets the full width, and hide
        # the activity log there to give the inspector the rows instead.
        narrow = event.size.width < 90
        self.screen.set_class(event.size.height < 17, "short")
        self.screen.set_class(event.size.height < 14, "tiny")
        self.screen.set_class(event.size.width < 46, "compact")
        self.query_one(Horizontal).set_class(narrow, "narrow")
        self.query_one(Log).display = event.size.height >= 22 and not narrow
        if narrow != self._narrow:
            self._narrow = narrow
            self.query_one("#brand", Static).update(self.brand_text(narrow))
            # Follow the layout defaults until the user starts browsing.
            if self._displayed is not None and not self.services.browsed:
                self._displayed = None
                self.show_device()

    def show_guide(self):
        guide = SERVICE_GUIDE if self.services.has_focus else DEVICE_GUIDE
        widget = self.query_one("#guide", Static)
        widget.update(Text(self.notice or guide))
        widget.tooltip = Text(self.notice) if self.notice else None

    def on_descendant_focus(self):
        self.show_guide()

    def action_copy_uuid(self):
        node = self.services.cursor_node
        if node and node.data:
            self.copy_to_clipboard(node.data)
            self.query_one("#guide", Static).update("sent uuid to terminal clipboard")
            self.set_timer(1.5, self.show_guide)

    def log_event(self, message):
        self.query_one(Log).write_line(f"{datetime.now():%H:%M:%S}  {clean(message)}")

    def tick_scan(self):
        if self.auto:
            self.action_refresh_devices()

    def action_auto(self):
        self.auto = not self.auto
        self.nearby.border_title = (
            " nearby · auto 8s " if self.auto else " nearby · dBm "
        )
        self.log_event("auto refresh enabled" if self.auto else "auto refresh paused")

    def action_refresh_devices(self):
        if not self.busy:
            self.busy = True
            self.scan_devices()

    @property
    def selected(self):
        i = self.nearby.highlighted
        if i is not None and i < len(self.devices):
            return self.devices[i]

    def failure(self, exc):
        message = clean(f"{str(exc) or type(exc).__name__} {getattr(exc, 'hint', '')}")
        self.log_event(message)
        self.notice = "press r to retry · " + message
        self.show_guide()

    @work
    async def scan_devices(self):
        try:
            self.log_event(
                "loading simulated advertisements"
                if self.demo
                else "scanning for 4 seconds…"
            )
            if self.demo:
                devices = [
                    replace(d, rssi=d.rssi + (0, -4, 3)[self.round % 3])
                    for d, _ in explorer.SAMPLES
                ]
                self.round += 1
            else:
                devices = await ble.scan(4)
            previous = self.selected
            self.devices = devices
            self.nearby.clear_options()
            self.nearby.add_options([label(d) for d in devices])
            if devices:
                self.nearby.highlighted = next(
                    (
                        i
                        for i, d in enumerate(devices)
                        if previous and d.address == previous.address
                    ),
                    0,
                )
            self.snapshots = {
                d.address: self.snapshots[d.address]
                for d in devices
                if d.address in self.snapshots
            }
            self.show_device()
            self.log_event(f"{len(devices)} nearby · select a device and press enter")
            self.notice = None
            self.show_guide()
        except (ble.BleakError, HaraldError, OSError, RuntimeError, ValueError) as exc:
            self.failure(exc)
        finally:
            self.busy = False

    def on_option_list_option_highlighted(self):
        self.show_device()

    def show_grant(self):
        device = self.selected
        text = "simulated · writes disabled" if self.demo else "no write grant"
        if device and not self.demo:
            try:
                grant = arm.display_grant(device.address)
                if grant:
                    expiry = datetime.fromtimestamp(grant.expires_at).strftime(
                        "%H:%M:%S"
                    )
                    text = f"cli grant · {grant.writes_left} writes until {expiry}"
            except (OSError, ValueError, KeyError, TypeError, OverflowError):
                text = "grant state unavailable"
        self.query_one("#grant", Static).update(text if device else "")

    def show_device(self):
        device = self.selected
        self.show_grant()
        title = self.query_one("#name", Static)
        status = self.query_one("#status", Static)
        if not device:
            title.update("no devices found")
            status.update("press r to scan again.")
            self._displayed = None
            self.services.cursor_line = -1
            self.services.clear()
            return
        # Reserve a full line for macOS's 36-character address if it wraps.
        name = Text(clean(device.name or "unnamed"))
        name.truncate(32, overflow="ellipsis")
        title.update(name.append(f"  ·  {clean(device.address)}"))
        snapshot = self.snapshots.get(device.address)
        if device.address == self.inspecting:
            status.update("inspecting services…")
        elif snapshot:
            line = Text("disconnected · ")
            if snapshot.battery is None:
                line.append("battery unavailable")
            else:
                filled = round(snapshot.battery / 10)
                line.append(
                    f"battery {snapshot.battery}%  "
                    + "━" * filled
                    + "┄" * (10 - filled),
                    style="bold #9ed6b0",
                )
            status.update(line)
        else:
            status.update("not connected · advertised services")

        # A scan may update signal strength without changing the selected
        # device. Keep the user's expanded services and scroll position.
        displayed = (
            device.address,
            snapshot.services if snapshot else device.service_uuids,
        )
        if displayed != self._displayed:
            self._displayed = displayed
            services = (
                snapshot.services
                if snapshot
                else [ble.ServiceInfo(uuid, []) for uuid in device.service_uuids]
            )
            self.services.populate(
                services, expanded=bool(snapshot and not self._narrow)
            )

    def on_option_list_option_selected(self):
        if self.selected and not self.busy:
            self.busy = True
            self.inspect_device(self.selected)

    @work
    async def inspect_device(self, device):
        self.inspecting = device.address
        self.show_device()
        try:
            self.log_event(f"connecting to {device.name or device.address}…")
            self.notice = "inspecting services…  disconnects automatically"
            self.show_guide()
            if self.demo:
                await asyncio.sleep(0.15)
                snapshot = next(
                    s for d, s in explorer.SAMPLES if d.address == device.address
                )
            else:
                snapshot = await explorer.inspect(device.address)
            self.snapshots[device.address] = snapshot
            self.log_event(
                f"{device.name or device.address} · {len(snapshot.services)} services · disconnected"
            )
            self.notice = None
            self.show_guide()
        except (ble.BleakError, HaraldError, OSError, RuntimeError, ValueError) as exc:
            self.failure(exc)
        finally:
            self.inspecting = None
            self.show_device()
            self.busy = False
