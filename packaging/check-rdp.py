"""Verify a real RDP PNG through an explicitly selected capture backend."""

import argparse
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from PIL import Image

from cygor.modules import lockon


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=("native", "external"))
    parser.add_argument("host")
    parser.add_argument("port", type=int)
    args = parser.parse_args()

    user = os.getenv("CYGOR_TEST_RDP_USER")
    password = os.getenv("CYGOR_TEST_RDP_PASSWORD")
    domain = os.getenv("CYGOR_TEST_RDP_DOMAIN")
    with TemporaryDirectory(prefix="cygor-rdp-") as tmp:
        directory = Path(tmp)
        if args.backend == "native":
            output = directory / "native.png"
            ok, message = lockon._rdp_capture_native(
                args.host, args.port, user, password, domain, output, 20,
            )
            assert ok, message
        else:
            tool_path, tool = lockon._find_rdp_tool()
            assert tool in {"xfreerdp", "xfreerdp3"}, "FreeRDP X11 client is required"
            with patch.object(lockon, "_rdp_capture_native", return_value=(False, "aardwolf unavailable")):
                result = lockon._capture_rdp_screenshot(
                    args.host, args.port, directory, tool, tool_path, 20, "1024x768",
                    user, password, domain,
                )
            assert result["status"] == "SUCCESS", result
            output = directory / result["screenshot_file"]
        with Image.open(output) as image:
            assert image.format == "PNG"
            assert image.convert("RGB").getbbox(), "Screenshot is blank"
    print(f"{args.backend} RDP screenshot check passed")


if __name__ == "__main__":
    main()
