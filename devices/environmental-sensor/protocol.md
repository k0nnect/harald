# environmental sensing

this reader targets the standard ble environmental sensing service (0000181a-0000-1000-8000-00805f9b34fb).
it has synthetic tests and still needs a hardware report. a proprietary
temperature beacon that only broadcasts manufacturer data will not work.

use `harald scan`, then `harald drive environmental-sensor <address>` with
the address or macos uuid of your own sensor. it connects once, reads each
supported characteristic and disconnects. it never sends writes.

| characteristic | little-endian representation | example |
| --- | --- | --- |
| temperature (2a6e) | signed 16-bit hundredths of a degree celsius | 66 08 = 21.50 °C |
| humidity (2a6f) | unsigned 16-bit hundredths of a percent | 94 11 = 45.00% |

values outside the physical range and malformed readings are discarded.
if several probes exist, the handle identifies the source.

## hardware report

this entry is still `in progress`: the decoding above is covered by
synthetic tests in `tests/test_environmental_sensor.py`, but no physical
sensor has been compared with its display yet (issue #1). a report that
closes it needs, with no addresses, serial numbers, keys or raw captures:

- sensor model, os and harald version, and firmware if known
- the sensor display temperature and humidity, in the units it shows
- the `harald drive environmental-sensor <address>` output for the same moment
- any difference between the two, including rounding

see the bluetooth sig [assigned numbers](https://www.bluetooth.com/specifications/assigned-numbers/)
and [gatt specification supplement](https://www.bluetooth.com/specifications/gss/).
