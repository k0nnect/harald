# changelog

## 0.3.4: keep device status visible in small terminals

2026-12-29

- in `harald demo` and `harald tui`, the selected device, connection state and battery reading stay in view while you scroll through services. a missing reading now says `battery unavailable`.
- small terminals show service names first. press tab to browse, enter to reveal the full uuid and c to copy it in supported terminals.
- a new pilot test resizes the running demo from 100×30 down to 40×12 and back, checking the device and battery reading on the rendered screen.

thanks to [@WilmerPrada](https://github.com/WilmerPrada) for [the layout and test suggestions](https://github.com/Textualize/textual/discussions/6820#discussioncomment-20868176).

## 0.3.3: uvx driver fix and device guides

2026-12-13

- fixed `uvx harald drive` on fresh installs. both bundled drivers can now load their dependencies from the uvx cache. try `uvx harald drive wh-1000xm5 --help` without connecting to a device.
- [search the device guides](https://k0nnect.github.io/harald/#devices) by model, feature or service uuid. the [sony wh-1000xm5](https://k0nnect.github.io/harald/devices/wh-1000xm5/) and [ble environmental sensor](https://k0nnect.github.io/harald/devices/environmental-sensor/) guides cover setup, commands and troubleshooting.
- the readme now opens with a real headphones demo. the offline demo is still available with `uvx harald demo`.

## 0.3.2: small terminal fixes and sensor tests

2026-12-13

- in terminals narrower than 90 columns, `harald demo` and `harald tui` stack the device list above the inspector and hide the activity log. tab now moves directly between the list and inspector. [#4](https://github.com/k0nnect/harald/pull/4)
- added 22 offline tests for the environmental sensor reader and a checklist for comparing readings with a physical sensor. [#3](https://github.com/k0nnect/harald/pull/3)

thanks to [@flaviomartil](https://github.com/flaviomartil) for both contributions.

## 0.3.1 · 2026-12-12

- refreshed the explorer, dashboard labels and demo recording.
- simplified the quick start now that the explorer is available on pypi.

## 0.3.0 · 2026-12-12

- try three simulated devices with `harald demo`. use `--plain` in logs or scripts.
- inspect live ble advertisements, services, characteristics, battery levels and grant status in `harald tui`. the explorer never writes to the device.
- check local dependencies with `harald doctor`. radio access is opt-in via `--scan`.
- explore captures, session notes and the library in `harald dashboard [capture]`.
- search `harald devices`, start a contribution with `harald device init` and run offline checks with `harald device validate` and `harald device test`.
- try the in-progress environmental sensor reader. physical verification is pending.
- add experimental windows ble support. classic still requires macos or linux.

## 0.2.2 · 2026-11-02

added experimental linux support for ble and classic via bluez.

## 0.2.1 · 2026-11-02

added mcp registry packaging.
