"""
ocr.py — 100% on-device text extraction.

No image ever leaves the machine. Only the scrubbed *text* is transmitted.

Backends, in preference order:
  1. Apple Vision (macOS)  — best accuracy, built in, no model download.
                             Needs: pip install pyobjc-framework-Vision
  2. Tesseract             — cross-platform fallback.
                             Needs: brew install tesseract && pip install pytesseract
"""

from __future__ import annotations

import platform
import subprocess
import tempfile
from pathlib import Path


class OCRUnavailable(RuntimeError):
    pass


# --------------------------------------------------------------------------
def _ocr_vision(path: Path, accurate: bool = True) -> str:
    """Apple Vision framework (VNRecognizeTextRequest). On-device, offline."""
    try:
        import Quartz
        import Vision
        from Foundation import NSURL
    except ImportError as exc:  # pragma: no cover
        raise OCRUnavailable(
            "pyobjc Vision bindings missing. Run:\n"
            "  pip install pyobjc-framework-Vision pyobjc-framework-Quartz"
        ) from exc

    url = NSURL.fileURLWithPath_(str(path))
    src = Quartz.CGImageSourceCreateWithURL(url, None)
    if src is None:
        raise OCRUnavailable(f"Could not read image: {path}")
    cg_image = Quartz.CGImageSourceCreateImageAtIndex(src, 0, None)

    lines: list[tuple[float, float, str]] = []

    def handler(request, error):
        for obs in request.results() or []:
            cand = obs.topCandidates_(1)
            if not cand:
                continue
            box = obs.boundingBox()
            # Vision origin is bottom-left; invert Y so sort is top-to-bottom.
            lines.append((1.0 - box.origin.y, box.origin.x, cand[0].string()))

    req = Vision.VNRecognizeTextRequest.alloc().initWithCompletionHandler_(handler)
    req.setRecognitionLevel_(
        Vision.VNRequestTextRecognitionLevelAccurate
        if accurate
        else Vision.VNRequestTextRecognitionLevelFast
    )
    req.setUsesLanguageCorrection_(True)

    handler_obj = Vision.VNImageRequestHandler.alloc().initWithCGImage_options_(cg_image, None)
    ok, err = handler_obj.performRequests_error_([req], None)
    if not ok:
        raise OCRUnavailable(f"Vision request failed: {err}")

    lines.sort(key=lambda t: (round(t[0], 2), t[1]))
    return "\n".join(t[2] for t in lines)


def _ocr_tesseract(path: Path) -> str:
    try:
        import pytesseract
        from PIL import Image
    except ImportError as exc:
        raise OCRUnavailable(
            "Tesseract backend missing. Run:\n"
            "  brew install tesseract && pip install pytesseract pillow"
        ) from exc
    return pytesseract.image_to_string(Image.open(path))


def extract_text(path: str | Path, backend: str = "auto") -> str:
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(path)

    if backend == "vision" or (backend == "auto" and platform.system() == "Darwin"):
        try:
            return _ocr_vision(path)
        except OCRUnavailable:
            if backend == "vision":
                raise
    return _ocr_tesseract(path)


# --------------------------------------------------------------------------
def capture_screenshot(interactive: bool = True) -> Path:
    """macOS interactive region capture. Writes to a temp file you should delete."""
    if platform.system() != "Darwin":
        raise OCRUnavailable("capture_screenshot() is macOS only")
    tmp = Path(tempfile.mkdtemp(prefix="xql-creator-")) / "capture.png"
    args = ["screencapture", "-x"]
    if interactive:
        args.append("-i")
    args.append(str(tmp))
    subprocess.run(args, check=True)
    if not tmp.exists():
        raise OCRUnavailable("Capture cancelled")
    return tmp


def clipboard_image() -> Path | None:
    """Pull an image off the macOS clipboard, if there is one."""
    if platform.system() != "Darwin":
        return None
    tmp = Path(tempfile.mkdtemp(prefix="xql-creator-")) / "clip.png"
    script = (
        f'set f to (POSIX file "{tmp}")\n'
        "try\n"
        "  set d to the clipboard as «class PNGf»\n"
        "  set fh to open for access f with write permission\n"
        "  write d to fh\n"
        "  close access fh\n"
        "on error\n"
        '  return "none"\n'
        "end try"
    )
    out = subprocess.run(["osascript", "-e", script], capture_output=True, text=True)
    return tmp if tmp.exists() and "none" not in out.stdout else None
