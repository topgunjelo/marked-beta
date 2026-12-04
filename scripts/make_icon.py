"""Render the shared cursive monogram at native Windows icon sizes to packaging/marked.ico."""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main() -> int:
    from PySide6.QtCore import QBuffer, QByteArray, QIODevice, QSize
    from PySide6.QtWidgets import QApplication

    from app.ui.components.widgets import app_icon

    QApplication([])
    sizes = (16, 20, 24, 32, 40, 48, 64, 128, 256)
    icon = app_icon(sizes)
    images = []
    for s in sizes:
        data = QByteArray()
        buf = QBuffer(data)
        buf.open(QIODevice.OpenModeFlag.WriteOnly)
        if not icon.pixmap(QSize(s, s), 1.0).toImage().save(buf, "PNG"):
            raise RuntimeError(f"Could not encode the {s}-pixel icon")
        images.append((s, bytes(data)))
    # ICO container with PNG-compressed entries (supported since Windows Vista)
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries, blobs = b"", b""
    for s, png in images:
        entries += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(png), offset)
        blobs += png
        offset += len(png)
    out = ROOT / "packaging" / "marked.ico"
    out.write_bytes(header + entries + blobs)
    print("wrote", out, out.stat().st_size, "bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
