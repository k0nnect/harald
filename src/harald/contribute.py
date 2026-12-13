"""Contributing to the device library: `harald device init|validate|test` and search.

`register` wires these into the cli. `harald device <slug>` still shows one entry;
the words `init`, `validate` and `test` in the slug's place pick an action instead,
so they can never be slugs. `harald devices [query] [--transport t] [--status s]`
lists the library through `filtered`.

- `init` writes `devices/<slug>/device.toml` from flags or a short wizard, a
  `protocol.md` skeleton, and copies `protocol.md` and `driver.py` over from
  `harald-work/<slug>/` when the playbook left them there.
- `validate` checks an entry's metadata and files: the keys rule, field values and
  types, uuids, which files a status needs, stray captures and keys.
- `test` does everything `validate` does, then reads `driver.py` closely: imports
  against its inline script metadata, the `__main__` guard, constants that must match
  `device.toml`, and calls a reviewer should look at.

Nothing here imports or runs a driver: a contributed `driver.py` is untrusted code,
so every check parses it (`ast`, `compile`) and reads it as text. No check touches a
radio. Findings print one per line; any error ends in a `LibraryError` (exit 2).
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import shutil
import sys
import tomllib
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, get_args

from harald import library
from harald.analyze import AES_KEY_SIZES, MODES
from harald.errors import LibraryError

ACTIONS = ("init", "validate", "test")
STATUSES: tuple[str, ...] = get_args(library.Status)
TRANSPORTS: tuple[str, ...] = get_args(library.Transport)
KEY_SCOPES: tuple[str, ...] = get_args(library.KeyScope)
KNOWN_FIELDS = (
    "name",
    "vendor",
    "status",
    "transport",
    "key_scope",
    "key_hex",
    "cipher",
    "service_uuids",
    "name_hint",
    "summary",
)
ENTRY_FILES = ("device.toml", "protocol.md", "driver.py")
WORK_ROOT = Path("harald-work")  # the playbook's workspace, as harald.workspace has it
TODO = "todo:"  # what init's skeleton leaves for the contributor to fill in
MAX_FILE_BYTES = 512 * 1024

Level = Literal["error", "warning"]

# files that must never land in devices/: captures, apps and key material
_FORBIDDEN_SUFFIXES = (
    ".apk",
    ".apks",
    ".xapk",
    ".ipa",
    ".btsnoop",
    ".pcap",
    ".pcapng",
    ".cfa",
    ".log",
    ".pklg",
    ".pem",
    ".key",
    ".der",
    ".p12",
)
_ADDRESS = re.compile(r"\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b", re.IGNORECASE)
# made-up addresses used in examples and help text
_PLACEHOLDER_OCTETS = re.compile(r"([0-9a-f])\1")
_LONG_HEX = re.compile(r"(?<![0-9a-fA-F-])[0-9a-fA-F]{32,}(?![0-9a-fA-F-])")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# import names whose distribution is named differently
_DIST_ALIASES = {
    "objc": "pyobjc",
    "foundation": "pyobjc",
    "iobluetooth": "pyobjc",
    "corebluetooth": "pyobjc",
    "crypto": "pycryptodome",
    "cryptodome": "pycryptodomex",
    "serial": "pyserial",
    "usb": "pyusb",
    "yaml": "pyyaml",
}
# calls and modules a reviewer should look at in a driver: they reach beyond the
# radio, or run or remove things.
_RISKY_CALLS = {
    "eval": "runs a string as code",
    "exec": "runs a string as code",
    "__import__": "imports by name at run time",
    "os.system": "runs a shell command",
    "os.popen": "runs a shell command",
    "os.remove": "deletes a file",
    "os.unlink": "deletes a file",
    "os.rmdir": "deletes a folder",
    "shutil.rmtree": "deletes a folder tree",
}
_RISKY_MODULES = {
    "subprocess": "runs other programs",
    "urllib": "talks to the network",
    "http": "talks to the network",
    "requests": "talks to the network",
    "httpx": "talks to the network",
    "aiohttp": "talks to the network",
    "ftplib": "talks to the network",
    "smtplib": "talks to the network",
    "pickle": "can run code while loading data",
    "marshal": "can load code objects",
}


@dataclass(frozen=True)
class Finding:
    slug: str
    level: Level
    message: str

    def __str__(self) -> str:
        return f"{self.slug}: {self.level}: {self.message}"


# --- the cli -----------------------------------------------------------------


def register(
    devices_parser: argparse.ArgumentParser,
    device_parser: argparse.ArgumentParser,
    devices_func: Callable[[argparse.Namespace], int],
    device_func: Callable[[argparse.Namespace], int],
) -> None:
    """Add search to `harald devices` and init/validate/test to `harald device`."""
    devices_parser.add_argument(
        "query",
        nargs="*",
        help="words that must all appear in an entry's slug, name, vendor, summary, "
        "name hint or service uuids (any case)",
    )
    devices_parser.add_argument(
        "--transport", choices=TRANSPORTS, help="only entries with this transport"
    )
    devices_parser.add_argument(
        "--status",
        type=_status_word,
        choices=STATUSES,
        help="only entries with this status: decoded, 'in progress' (or in-progress) "
        "or wanted",
    )
    devices_parser.set_defaults(func=devices_func)

    device_parser.add_argument(
        "slug",
        metavar="slug|init|validate|test",
        help="a library slug to show it, or an action: init starts an entry, "
        "validate checks its metadata and files, test also reads its driver. "
        "run harald device <action> --help for each action's options",
    )
    device_parser.add_argument("rest", nargs=argparse.REMAINDER, help=argparse.SUPPRESS)

    def dispatch(args: argparse.Namespace) -> int:
        if args.slug not in ACTIONS:
            if args.rest:
                raise LibraryError(
                    f"unexpected arguments: {' '.join(args.rest)}",
                    hint="harald device <slug> takes no more arguments; "
                    "the actions are init, validate and test",
                )
            return device_func(args)
        parser = _action_parser(args.slug)
        try:
            sub = parser.parse_args(args.rest)
        except SystemExit as exc:  # --help or a usage error, already printed
            return int(exc.code or 0)
        return sub.action(sub)

    device_parser.description = (
        "show one device library entry, or start (init), check (validate) or "
        "statically test (test) one"
    )
    device_parser.set_defaults(func=dispatch)


def filtered(
    args: argparse.Namespace, *, root: Path | None = None
) -> list[library.DeviceMeta]:
    """The library entries matching `args.query`, `args.transport` and `args.status`."""
    words = [w.lower() for w in (getattr(args, "query", None) or []) if w.strip()]
    transport = getattr(args, "transport", None)
    status = getattr(args, "status", None)
    status = _status_word(status) if status else None
    found = []
    for meta in library.list_devices(root=root):
        if transport and meta.transport != transport:
            continue
        if status and meta.status != status:
            continue
        haystack = " ".join(
            [
                meta.slug,
                meta.name,
                meta.vendor,
                meta.summary,
                meta.name_hint,
                *meta.service_uuids,
            ]
        ).lower()
        if all(w in haystack for w in words):
            found.append(meta)
    return found


def _status_word(text: str) -> str:
    """Accept `in-progress` and `in_progress` for `in progress`."""
    return re.sub(r"[-_]+", " ", text.strip().lower())


def _action_parser(action: str) -> argparse.ArgumentParser:
    prog = f"harald device {action}"
    root_help = (
        "the library folder (default ./devices when it exists, else the "
        "installed library)"
    )
    if action == "init":
        p = argparse.ArgumentParser(
            prog=prog,
            description="start a device library entry: writes device.toml, a "
            "protocol.md skeleton, and copies protocol.md and driver.py from "
            "harald-work/<slug>/ when they are there. asks for whatever the flags "
            "leave out when run in a terminal",
        )
        p.add_argument("new_slug", nargs="?", metavar="slug", help="e.g. demo-lamp")
        p.add_argument("--name", metavar="text")
        p.add_argument("--vendor", metavar="text")
        p.add_argument("--status", type=_status_word, choices=STATUSES)
        p.add_argument("--transport", choices=TRANSPORTS)
        p.add_argument("--key-scope", choices=KEY_SCOPES)
        p.add_argument("--key-hex", metavar="hex", help="only for an app-wide key")
        p.add_argument("--cipher", choices=(*MODES, "none"))
        p.add_argument(
            "--service-uuid",
            action="append",
            dest="service_uuids",
            metavar="uuid",
            help="repeat for more than one",
        )
        p.add_argument(
            "--name-hint", metavar="text", help="the start of the name the gadget shows"
        )
        p.add_argument("--summary", metavar="text")
        p.add_argument(
            "--from",
            dest="source",
            metavar="folder",
            help="copy protocol.md and driver.py from here (default harald-work/<slug>)",
        )
        p.add_argument(
            "--root", metavar="folder", help="the library folder (default ./devices)"
        )
        p.add_argument(
            "--no-input", action="store_true", help="never ask; fail instead"
        )
        p.add_argument(
            "--force", action="store_true", help="overwrite an existing entry"
        )
        p.set_defaults(action=_init)
        return p
    p = argparse.ArgumentParser(
        prog=prog,
        description=(
            "check library entries offline: metadata, the keys rule, which files "
            "the status needs, stray captures and keys. never runs a driver"
            if action == "validate"
            else "everything validate checks, then read each driver.py without "
            "running it: imports against its script metadata, the __main__ guard, "
            "constants that must match device.toml, and calls worth a review"
        ),
    )
    p.add_argument(
        "targets",
        nargs="*",
        metavar="slug|folder",
        help="entries to check (default every entry in the library folder)",
    )
    p.add_argument("--root", metavar="folder", help=root_help)
    p.add_argument("--strict", action="store_true", help="treat warnings as errors")
    p.set_defaults(action=_validate if action == "validate" else _test)
    return p


def _library_root(given: str | None) -> Path:
    if given:
        return Path(given)
    local = Path("devices")
    return local if local.is_dir() else library.devices_root()


def _validate(args: argparse.Namespace) -> int:
    return _report(args, deep=False)


def _test(args: argparse.Namespace) -> int:
    return _report(args, deep=True)


def _report(args: argparse.Namespace, *, deep: bool) -> int:
    root = _library_root(args.root)
    entries = _resolve(args.targets, root)
    if not entries:
        print(f"no entries in {root}")
        return 0
    findings: list[Finding] = []
    for path in entries:
        findings.extend(check_entry(path, deep=deep))
    for f in findings:
        print(f)
    errors = sum(f.level == "error" for f in findings)
    warnings = len(findings) - errors
    if args.strict:
        errors, warnings = errors + warnings, 0
    what = "tested" if deep else "validated"
    count = f"{len(entries)} {'entry' if len(entries) == 1 else 'entries'}"
    print(f"{what} {count}: {_plural(errors, 'error')}, {_plural(warnings, 'warning')}")
    if errors:
        raise LibraryError(
            f"{_plural(errors, 'problem')} to fix",
            hint="fix the errors above, then run this again",
        )
    return 0


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _resolve(targets: list[str], root: Path) -> list[Path]:
    """Entry folders: each target as a folder when it is one, else as a slug."""
    if not targets:
        if not root.is_dir():
            raise LibraryError(f"no library folder at {root}", hint="pass --root")
        return sorted(
            p
            for p in root.iterdir()
            if p.is_dir() and not p.name.startswith((".", "_"))
        )
    paths = []
    for target in targets:
        path = Path(target)
        if ("/" in target or target in (".", "..")) and path.is_dir():
            paths.append(path)
        else:
            library.check_slug(target)
            path = root / target
            if not path.is_dir():
                raise LibraryError(
                    f"no entry {target} in {root}",
                    hint="run: harald device init " + target,
                )
            paths.append(path)
    return paths


# --- checks ------------------------------------------------------------------


def check_entry(path: Path, *, deep: bool = False) -> list[Finding]:
    """Every problem with the entry folder at `path`. `deep` adds the driver checks."""
    slug = path.resolve().name
    out: list[Finding] = []

    def add(level: Level, message: str) -> None:
        out.append(Finding(slug, level, message))

    try:
        library.check_slug(slug)
    except LibraryError as exc:
        add("error", f"{exc.message}; {exc.hint}")
    _check_files(path, add)
    toml_path = path / "device.toml"
    if not toml_path.is_file():
        add("error", "missing device.toml")
        return out
    try:
        data = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        add("error", f"device.toml does not parse: {str(exc).lower()}")
        return out
    meta = _check_meta(data, slug, add)
    if meta is None:
        return out
    texts = _check_docs(path, meta, add)
    tree = None
    driver = path / "driver.py"
    if driver.is_file():
        tree = _check_driver(driver, texts.get("driver.py", ""), add)
    if deep:
        if tree is not None:
            _inspect_driver(tree, texts.get("driver.py", ""), meta, add)
        protocol = texts.get("protocol.md", "")
        if protocol:
            _inspect_protocol(protocol, meta, add)
    return out


Add = Callable[[Level, str], None]


def _check_files(path: Path, add: Add) -> None:
    for item in sorted(path.iterdir()):
        if item.name == "__pycache__" or item.name.startswith("."):
            continue
        if item.suffix.lower() in _FORBIDDEN_SUFFIXES:
            add(
                "error",
                f"{item.name} does not belong in the library: captures, vendor apps "
                "and key files stay in harald-work/",
            )
        elif item.name not in ENTRY_FILES:
            add(
                "warning",
                f"unexpected {'folder' if item.is_dir() else 'file'} {item.name}",
            )
        if item.is_file() and item.stat().st_size > MAX_FILE_BYTES:
            add("warning", f"{item.name} is over {MAX_FILE_BYTES // 1024} kib")


def _check_meta(data: dict[str, Any], slug: str, add: Add) -> library.DeviceMeta | None:
    for field in data:
        if field not in KNOWN_FIELDS:
            add("warning", f"unknown field {field} in device.toml")
    for field in (
        "name",
        "vendor",
        "status",
        "key_scope",
        "transport",
        "cipher",
        "key_hex",
        "name_hint",
        "summary",
    ):
        if field in data and not isinstance(data[field], str):
            add("error", f"{field} must be a string")
            return None
    uuids = data.get("service_uuids", [])
    if not isinstance(uuids, list) or not all(isinstance(u, str) for u in uuids):
        add("error", "service_uuids must be a list of strings")
        return None
    try:
        meta = library.validate_meta(data, slug)
    except LibraryError as exc:
        message = exc.message.removeprefix(f"{slug}: ")
        add("error", f"{message}; {exc.hint}" if exc.hint else message)
        return None
    for field in ("name", "vendor"):
        if not getattr(meta, field).strip():
            add("error", f"{field} is empty")
    if not meta.summary.strip():
        add("warning", "no summary: harald devices shows it and search reads it")
    for u in meta.service_uuids:
        if not _UUID.fullmatch(u):
            add(
                "error",
                f"service uuid {u!r} is not a full lowercase uuid, "
                "e.g. 0000ffe0-0000-1000-8000-00805f9b34fb",
            )
    if len(set(meta.service_uuids)) != len(meta.service_uuids):
        add("warning", "service_uuids lists the same uuid twice")
    if meta.key_scope == "app-wide":
        if not meta.key_hex:
            add("error", "key_scope is app-wide but there is no key_hex")
        elif not meta.cipher:
            add("error", "key_hex is set but cipher is not; use " + " or ".join(MODES))
    if meta.key_hex:
        try:
            key = bytes.fromhex(meta.key_hex)
        except ValueError:
            add("error", "key_hex is not hex")
        else:
            if len(key) not in AES_KEY_SIZES:
                sizes = ", ".join(str(n * 2) for n in AES_KEY_SIZES)
                add("error", f"key_hex has {len(key)} bytes; use {sizes} hex digits")
    elif meta.cipher:
        add("warning", "cipher is set but there is no key_hex")
    classic = meta.transport == "classic"
    if (
        meta.status == "decoded"
        and not meta.service_uuids
        and (classic or not meta.name_hint)
    ):
        add(
            "error",
            "a decoded entry needs service_uuids"
            + (
                " (the rfcomm service uuid)"
                if classic
                else ", or a name_hint for a gadget that does not advertise one"
            ),
        )
    return meta


def _check_docs(path: Path, meta: library.DeviceMeta, add: Add) -> dict[str, str]:
    """Check protocol.md and driver.py exist when they must; return their text."""
    texts: dict[str, str] = {}
    for name in ("protocol.md", "driver.py"):
        file = path / name
        if not file.is_file():
            if meta.status == "decoded":
                add("error", f"a decoded entry needs {name}")
            continue
        try:
            text = file.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            add("error", f"{name} is not utf-8 text")
            continue
        texts[name] = text
        if not text.strip():
            add("error", f"{name} is empty")
        elif _has_todo(text):
            level: Level = "error" if meta.status == "decoded" else "warning"
            add(level, f"{name} still has todo: lines from harald device init")
        _check_leaks(name, text, meta, add)
    return texts


def _has_todo(text: str) -> bool:
    return any(TODO in line.lower() for line in text.splitlines())


def _check_leaks(name: str, text: str, meta: library.DeviceMeta, add: Add) -> None:
    for address in sorted(set(_ADDRESS.findall(text))):
        if not _is_placeholder_address(address):
            add(
                "warning",
                f"{name} has the bluetooth address {address}; "
                "use a made-up one such as aa:bb:cc:11:22:33 unless it is not a unit's",
            )
    allowed = {meta.key_hex.lower()} if meta.key_hex else set()
    for run in sorted(set(_LONG_HEX.findall(text))):
        if run.lower() not in allowed:
            add(
                "warning",
                f"{name} has a long hex string {run[:12]}...; make sure it is not a "
                "per-unit or pairing key",
            )


def _is_placeholder_address(address: str) -> bool:
    octets = address.lower().split(":")
    if all(o == octets[0] for o in octets):  # 00:00:..., ff:ff:...
        return True
    if all(_PLACEHOLDER_OCTETS.fullmatch(o) for o in octets):  # aa:bb:cc:11:22:33
        return True
    return "".join(octets) in ("001122334455", "112233445566", "123456789abc")


def _check_driver(driver: Path, text: str, add: Add) -> ast.Module | None:
    """Parse and compile the driver without running it; check its shape."""
    if not text:
        return None
    try:
        tree = ast.parse(text, filename=str(driver))
        compile(tree, str(driver), "exec", dont_inherit=True)
    except SyntaxError as exc:
        add(
            "error",
            f"driver.py does not compile: {exc.msg.lower()} (line {exc.lineno})",
        )
        return None
    metadata = _script_metadata(text, add)
    if metadata is None:
        add(
            "error",
            "driver.py has no inline script metadata (a # /// script block), "
            "so uv run cannot install what it needs",
        )
    for node in ast.walk(tree):
        names = _imported(node)
        if any(n == "harald" or n.startswith("harald.") for n in names):
            add("error", "driver.py imports harald; a driver must stand alone")
        if isinstance(node, ast.ImportFrom) and node.level:
            add("error", "driver.py uses a relative import; a driver must stand alone")
    hint = _constant(tree, "ADDRESS_HINT")
    if isinstance(hint, str) and hint:
        add(
            "error",
            f'ADDRESS_HINT is {hint!r}; set it to "" so the driver finds any unit, '
            "not only yours",
        )
    return tree


def _script_metadata(text: str, add: Add) -> dict[str, Any] | None:
    try:
        return library.script_metadata(text)
    except tomllib.TOMLDecodeError as exc:
        add("error", f"driver.py script metadata does not parse: {str(exc).lower()}")
        return {}


def _imported(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Import):
        return [a.name for a in node.names]
    if isinstance(node, ast.ImportFrom) and node.module and not node.level:
        return [node.module]
    return []


def _constant(tree: ast.Module, name: str) -> Any:
    """The literal a module-level `name = ...` assigns, or None."""
    for node in tree.body:
        targets: list[ast.expr] = []
        value = None
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        if any(isinstance(t, ast.Name) and t.id == name for t in targets):
            try:
                return ast.literal_eval(value)
            except ValueError:
                return None
    return None


def _inspect_driver(
    tree: ast.Module, text: str, meta: library.DeviceMeta, add: Add
) -> None:
    if not ast.get_docstring(tree):
        add("warning", "driver.py has no docstring; start it with how to run it")
    if not any(_is_main_guard(node) for node in tree.body):
        add(
            "error",
            'driver.py has no if __name__ == "__main__": guard, so it does its work '
            "on import",
        )
    modules = {n.split(".")[0] for node in ast.walk(tree) for n in _imported(node)}
    if "argparse" not in modules:
        add(
            "warning", "driver.py does not use argparse; a driver has its own small cli"
        )
    metadata = _script_metadata(text, lambda *_: None) or {}
    deps = metadata.get("dependencies", [])
    declared = {_dist_name(d) for d in deps if isinstance(d, str)}
    stdlib = set(sys.stdlib_module_names) | {"__future__"}
    for module in sorted(modules - stdlib):
        wanted = _DIST_ALIASES.get(module.lower(), module)
        if not any(_dist_matches(wanted, d) for d in declared):
            add(
                "error",
                f"driver.py imports {module} but its script metadata does not list it "
                "in dependencies",
            )
    for module in sorted(modules & set(_RISKY_MODULES)):
        add(
            "warning",
            f"driver.py imports {module}, which {_RISKY_MODULES[module]}; "
            "reviewers will ask why",
        )
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _call_name(node.func)
            if name in _RISKY_CALLS:
                add(
                    "warning",
                    f"driver.py calls {name} (line {node.lineno}), which "
                    f"{_RISKY_CALLS[name]}; reviewers will ask why",
                )
    service = _constant(tree, "SERVICE_UUID")
    if isinstance(service, str) and service.lower() not in meta.service_uuids:
        add(
            "error",
            f"driver.py SERVICE_UUID {service} is not in device.toml service_uuids",
        )
    name_hint = _constant(tree, "NAME_HINT")
    if isinstance(name_hint, str) and name_hint != meta.name_hint:
        add(
            "warning",
            f"driver.py NAME_HINT {name_hint!r} differs from device.toml name_hint "
            f"{meta.name_hint!r}",
        )


def _is_main_guard(node: ast.stmt) -> bool:
    if not isinstance(node, ast.If) or not isinstance(node.test, ast.Compare):
        return False
    sides = [node.test.left, *node.test.comparators]
    return any(isinstance(s, ast.Name) and s.id == "__name__" for s in sides) and any(
        isinstance(s, ast.Constant) and s.value == "__main__" for s in sides
    )


def _call_name(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        return f"{func.value.id}.{func.attr}"
    return ""


def _dist_name(requirement: str) -> str:
    match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", requirement)
    return _normalize(match.group(1)) if match else ""


def _normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _dist_matches(module: str, dist: str) -> bool:
    """Whether the distribution `dist` plausibly provides the import `module`."""
    wanted = _normalize(module)
    return dist == wanted or dist.startswith(wanted + "-")


def _inspect_protocol(text: str, meta: library.DeviceMeta, add: Add) -> None:
    if not re.search(r"(?m)^#{1,6} ", text):
        add("warning", "protocol.md has no headings")
    lowered = text.lower()
    for u in meta.service_uuids:
        if u not in lowered:
            add("warning", f"protocol.md does not mention the service uuid {u}")


# --- init --------------------------------------------------------------------


def _init(args: argparse.Namespace) -> int:
    interactive = not args.no_input and sys.stdin.isatty() and sys.stdout.isatty()
    ask = _Asker(interactive)
    root = Path(args.root) if args.root else Path("devices")
    if not root.is_dir():
        raise LibraryError(
            f"no library folder at {root}",
            hint="run this from a harald checkout, or pass --root",
        )
    slug = ask(
        "slug (lowercase letters, digits and hyphens)",
        args.new_slug,
        check=library.check_slug,
    )
    entry = root / slug
    if (entry / "device.toml").exists() and not args.force:
        raise LibraryError(
            f"{entry} already has a device.toml",
            hint=f"pass --force to overwrite, or run: harald device validate {slug}",
        )
    data: dict[str, Any] = {
        "name": ask("name", args.name, check=_nonempty),
        "vendor": ask("vendor", args.vendor, check=_nonempty),
    }
    data["status"] = ask(
        f"status ({', '.join(STATUSES)})",
        args.status,
        default="wanted",
        check=_choice(STATUSES, _status_word),
    )
    data["transport"] = ask(
        "transport (ble or classic)",
        args.transport,
        default="ble",
        check=_choice(TRANSPORTS),
    )
    key_default = "app-wide" if args.key_hex else "none"
    data["key_scope"] = ask(
        "key scope (app-wide only for a key identical on every unit, else none)",
        args.key_scope,
        default=key_default,
        check=_choice(KEY_SCOPES),
    )
    if data["key_scope"] == "app-wide":
        data["key_hex"] = ask("app-wide key, in hex", args.key_hex, check=_key_hex)
        data["cipher"] = ask(
            f"cipher ({' or '.join(MODES)})", args.cipher, check=_choice(MODES)
        )
    elif args.key_hex:
        raise LibraryError(
            "per-unit keys must not be published",
            hint="only app-wide keys (identical on every unit, shipped in the vendor "
            "app) may live in devices/",
        )
    elif args.cipher and args.cipher != "none":
        data["cipher"] = args.cipher
    uuids = args.service_uuids
    if uuids is None:
        answer = ask(
            "service uuids, comma separated"
            + (" (the rfcomm service uuid)" if data["transport"] == "classic" else ""),
            None,
            default="",
            check=_uuid_list,
        )
        uuids = [u for u in answer.split(",") if u]
    data["service_uuids"] = [_uuid(u) for u in uuids]
    data["name_hint"] = ask(
        "name hint (the start of the name the gadget shows, without a serial)",
        args.name_hint,
        default="",
    )
    data["summary"] = ask("one-line summary", args.summary, default="")
    meta = library.validate_meta(data, slug)  # the keys rule, once more

    entry.mkdir(parents=True, exist_ok=True)
    written = [_write(entry / "device.toml", render_toml(data))]
    source = Path(args.source) if args.source else WORK_ROOT / slug
    if args.source and not source.is_dir():
        raise LibraryError(f"no folder at {source}", hint="check the --from path")
    for name in ("protocol.md", "driver.py"):
        src, dest = source / name, entry / name
        if dest.exists() and not args.force:
            print(f"kept {dest}")
            continue
        if src.is_file():
            shutil.copyfile(src, dest)
            written.append(f"copied {src} to {dest}")
            if name == "driver.py" and _clear_address_hint(dest):
                written.append(f"cleared ADDRESS_HINT in {dest}")
        elif name == "protocol.md":
            written.append(_write(dest, render_protocol(meta)))
    for line in written:
        print(line)
    if meta.status == "decoded" and not (entry / "driver.py").is_file():
        print(f"a decoded entry also needs {entry / 'driver.py'}")
    print(f"next: harald device validate {slug}, then harald device test {slug}")
    return 0


class _Asker:
    """Take a flag's value, or ask in a terminal, or fall back to a default."""

    def __init__(self, interactive: bool) -> None:
        self.interactive = interactive

    def __call__(
        self,
        prompt: str,
        given: str | None,
        *,
        default: str | None = None,
        check: Callable[[str], Any] | None = None,
    ) -> str:
        if given is not None:
            return self._checked(given, check)
        if not self.interactive:
            if default is not None:
                return self._checked(default, check)
            field = prompt.split(" (")[0]
            raise LibraryError(
                f"missing {field}",
                hint="pass it as a flag (see harald device init --help), "
                "or run this in a terminal to be asked",
            )
        suffix = f" [{default}]" if default else ""
        while True:
            try:
                answer = input(f"{prompt}{suffix}: ").strip()
            except EOFError:
                raise LibraryError("init stopped", hint="nothing was written") from None
            if not answer and default is not None:
                answer = default
            try:
                return self._checked(answer, check)
            except LibraryError as exc:
                print(f"  {exc.message}" + (f"; {exc.hint}" if exc.hint else ""))

    @staticmethod
    def _checked(value: str, check: Callable[[str], Any] | None) -> str:
        value = value.strip()
        if check is None:
            return value
        result = check(value)
        return result if isinstance(result, str) else value


def _nonempty(value: str) -> str:
    if not value:
        raise LibraryError("this cannot be empty")
    return value


def _choice(
    allowed: Iterable[str], normalize: Callable[[str], str] = str.lower
) -> Callable[[str], str]:
    allowed = tuple(allowed)

    def check(value: str) -> str:
        value = normalize(value)
        if value not in allowed:
            raise LibraryError(
                f"unknown value {value!r}", hint=f"use {' or '.join(allowed)}"
            )
        return value

    return check


def _key_hex(value: str) -> str:
    value = value.replace(" ", "").lower()
    try:
        key = bytes.fromhex(value)
    except ValueError:
        raise LibraryError(
            "not hex", hint="e.g. 00112233445566778899aabbccddeeff"
        ) from None
    if len(key) not in AES_KEY_SIZES:
        raise LibraryError(
            f"a key of {len(key)} bytes", hint="aes keys are 16, 24 or 32 bytes"
        )
    return value


def _uuid(value: str) -> str:
    """A full lowercase uuid; 16- and 32-bit short forms expand on the bluetooth base."""
    text = value.strip().lower()
    if re.fullmatch(r"(0x)?[0-9a-f]{4}|(0x)?[0-9a-f]{8}", text):
        short = text.removeprefix("0x").rjust(8, "0")
        text = f"{short}-0000-1000-8000-00805f9b34fb"
    try:
        return str(uuid.UUID(text))
    except ValueError:
        raise LibraryError(
            f"not a uuid: {value!r}", hint="e.g. 0000ffe0-0000-1000-8000-00805f9b34fb"
        ) from None


def _uuid_list(value: str) -> str:
    return ",".join(_uuid(u) for u in value.split(",") if u.strip())


def _write(path: Path, text: str) -> str:
    path.write_text(text, encoding="utf-8")
    return f"wrote {path}"


def _clear_address_hint(driver: Path) -> bool:
    text = driver.read_text(encoding="utf-8")
    cleared, n = re.subn(
        r'(?m)^(ADDRESS_HINT\s*(?::\s*str\s*)?=\s*)(["\'])(?!\2).+?\2', r'\1""', text
    )
    if n:
        driver.write_text(cleared, encoding="utf-8")
    return bool(n)


def render_toml(data: dict[str, Any]) -> str:
    """`device.toml` text for `data`, fields in the order CONTRIBUTING.md shows."""
    lines = []
    for field in KNOWN_FIELDS:
        value = data.get(field)
        if value in (None, "") or (field == "service_uuids" and not value):
            continue
        if field == "transport" and value == "ble":
            continue  # ble is what a missing transport means
        if isinstance(value, list):
            text = "[" + ", ".join(json.dumps(v) for v in value) + "]"
        else:
            text = json.dumps(value, ensure_ascii=False)  # a valid toml basic string
        lines.append(f"{field} = {text}")
    return "\n".join(lines) + "\n"


def render_protocol(meta: library.DeviceMeta) -> str:
    """A `protocol.md` skeleton whose `todo:` lines validate flags until filled in."""
    services = (
        "\n".join(f"- `{u}`" for u in meta.service_uuids) or f"- {TODO} the uuids"
    )
    if meta.transport == "classic":
        link = (
            "## service and channel\n\n"
            f"{services}\n\n"
            f"{TODO} how to find the rfcomm channel (from the service record, never "
            "hardcoded) and whether the vendor app must be closed first.\n"
        )
    else:
        link = (
            "## services and characteristics\n\n"
            f"{services}\n\n"
            f"{TODO} each characteristic used: uuid, properties (read, write, "
            "notify) and what it carries.\n"
        )
    cipher = (
        f"## encryption\n\n{meta.cipher}, with the app-wide key in device.toml. "
        f"{TODO} what is encrypted and how it is padded.\n\n"
        if meta.cipher
        else ""
    )
    return (
        f"# {meta.vendor} {meta.name}".lower().strip()
        + "\n\n"
        + f"{TODO} one paragraph: what this covers, and which unit and firmware the "
        'facts marked "seen" come from.\n\n' + link + "\n" + cipher + "## commands\n\n"
        "| command | payload | reply |\n|---|---|---|\n"
        f"| {TODO} | | |\n"
    )
