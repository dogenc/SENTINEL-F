"""Package the original square mark as a Windows multi-resolution icon."""
from pathlib import Path
from PIL import Image


if __name__ == "__main__":
    path = Path(__file__).resolve().parents[1] / "resources" / "sentinel.png"
    with Image.open(path) as mark:
        if mark.width != mark.height or mark.width < 256:
            raise ValueError("Expected square brand mark, minimum 256 px")
        mark.convert("RGBA").save(path.with_suffix(".ico"), format="ICO",
                                  sizes=[(n, n) for n in (16, 24, 32, 48, 64, 128, 256)])
