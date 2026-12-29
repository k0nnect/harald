"""Regenerate the demo gif and site still with uv run tools/demo/explorer.py."""

import asyncio
import os
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from harald.tui import Explorer


async def record(folder):
    app = Explorer(demo=True)
    frames = []
    async with app.run_test(size=(104, 32)) as pilot:
        for i, (key, delay) in enumerate(
            [
                ("", 170),
                ("enter", 280),
                ("down", 95),
                ("tab", 95),
                ("enter", 170),
                ("tab", 75),
                ("enter", 220),
                ("down", 90),
                ("enter", 180),
                ("r", 95),
                ("up", 75),
                ("up", 180),
            ]
        ):
            if key:
                await pilot.press(key)
            await app.workers.wait_for_complete()
            await pilot.pause()
            svg = app.save_screenshot(f"{i}.svg", path=folder)
            png = str(Path(folder) / f"{i}.png")
            await asyncio.to_thread(
                subprocess.run,
                ["rsvg-convert", "-w", "1130", svg, "-o", png],
                check=True,
            )
            frames.extend(["-delay", str(delay), png])
    # Use the inspected greenhouse for the site's reduced-motion alternative.
    shutil.copyfile(Path(folder) / "1.png", "docs/site/still.png")
    await asyncio.to_thread(
        subprocess.run,
        ["magick", *frames, "-loop", "0", "-layers", "Optimize", "assets/demo.gif"],
        check=True,
    )


if __name__ == "__main__":
    os.environ.pop("NO_COLOR", None)
    with TemporaryDirectory() as folder:
        asyncio.run(record(folder))
