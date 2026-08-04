"""
agent.py — the local agent.

Pipeline:
    image -> OCR (local) -> scrub (local) -> [HUMAN GATE] -> Claude API
          -> response -> rehydrate (local) -> stdout

The human gate is on by default. It prints the exact bytes that will leave the
machine and waits for you to approve. Turn it off with --no-confirm only once
you trust your policy.yaml against your real traffic.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

import yaml

from .ocr import capture_screenshot, clipboard_image, extract_text
from .scrub import RedactionFailure, Scrubber
from .vault import DEFAULT_STATE_DIR, Vault

MODEL = "claude-opus-5"
API_URL = "https://api.anthropic.com/v1/messages"

SYSTEM_PROMPT = """You are assisting a security engineer.

The text you receive has been machine-redacted before transmission. Placeholders
of the form <KIND_XXXXXX> (e.g. <HOST_A3F2QB>, <PERSON_9KD1MZ>, <TICKET_QQ82LM>)
stand in for identifiers that were removed at the source.

Rules:
- Treat each placeholder as a stable opaque identifier. The same placeholder
  always means the same underlying thing.
- Reuse the exact placeholder text in your response. Do not guess, expand, or
  invent what it might stand for, and do not ask what it stands for.
- Do not speculate about which organization, product, or individual is involved.
- Answer the technical question as posed."""


# --------------------------------------------------------------------------
def load_policy(path: Path) -> dict:
    if not path.exists():
        raise SystemExit(f"Policy file not found: {path}\nCopy policy.example.yaml to {path}")
    return yaml.safe_load(path.read_text()) or {}


def call_claude(prompt: str, system: str = SYSTEM_PROMPT, max_tokens: int = 16384) -> str:
    """Uses the official SDK if present, else a plain HTTPS POST.

    max_tokens covers thinking AND response text together, and this model thinks
    by default -- so the budget is deliberately generous. Too tight and answers
    truncate mid-sentence rather than erroring. Both response parsers below
    filter on type == "text", so thinking blocks are ignored either way.
    """
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        raise SystemExit("ANTHROPIC_API_KEY is not set.")

    try:
        import anthropic

        client = anthropic.Anthropic(api_key=api_key)
        msg = client.messages.create(
            model=MODEL,
            max_tokens=max_tokens,
            system=system,
            messages=[{"role": "user", "content": prompt}],
        )
        return "".join(b.text for b in msg.content if b.type == "text")
    except ImportError:
        pass

    import urllib.request

    payload = json.dumps(
        {
            "model": MODEL,
            "max_tokens": max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": prompt}],
        }
    ).encode()
    req = urllib.request.Request(
        API_URL,
        data=payload,
        headers={
            "content-type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        },
    )
    with urllib.request.urlopen(req, timeout=180) as resp:
        data = json.loads(resp.read())
    return "".join(b["text"] for b in data.get("content", []) if b.get("type") == "text")


# --------------------------------------------------------------------------
def audit(state_dir: Path, record: dict) -> None:
    """Append-only local audit log. Records hashes and counts, never plaintext.

    This is what you show your security team when they ask what left the laptop.
    """
    state_dir.mkdir(parents=True, exist_ok=True)
    logfile = state_dir / "audit.jsonl"
    fd = os.open(logfile, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a") as fh:
        fh.write(json.dumps(record) + "\n")


def run(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir)
    policy = load_policy(Path(args.policy))

    vault = Vault(
        mode=policy.get("token_mode", "hmac"),
        state_dir=state_dir,
        persist=policy.get("persist_vault", False),
    )
    scrubber = Scrubber(
        vault=vault,
        denylist=policy.get("denylist", {}),
        allowlist=set(policy.get("allowlist", [])),
        use_ner=policy.get("use_ner", False),
    )

    # ---- 1. acquire text -------------------------------------------------
    tmp_image: Path | None = None
    if args.text:
        raw = args.text
        source = "argv"
    elif args.stdin:
        raw = sys.stdin.read()
        source = "stdin"
    elif args.image:
        raw = extract_text(args.image, backend=args.ocr_backend)
        source = f"image:{Path(args.image).name}"
    elif args.clipboard:
        tmp_image = clipboard_image()
        if not tmp_image:
            print("No image on clipboard.", file=sys.stderr)
            return 1
        raw = extract_text(tmp_image, backend=args.ocr_backend)
        source = "clipboard"
    else:
        tmp_image = capture_screenshot()
        raw = extract_text(tmp_image, backend=args.ocr_backend)
        source = "screencapture"

    if not raw.strip():
        print("OCR produced no text.", file=sys.stderr)
        return 1

    # The raw image is a liability. Delete it immediately.
    if tmp_image and not args.keep_image:
        try:
            tmp_image.unlink()
            tmp_image.parent.rmdir()
        except OSError:
            pass

    # ---- 2. scrub --------------------------------------------------------
    try:
        clean, report = scrubber.scrub(raw)
    except RedactionFailure as exc:
        print(f"\n\033[31mBLOCKED — nothing was transmitted.\033[0m\n{exc}", file=sys.stderr)
        return 2

    prompt = f"{args.question}\n\n---\n{clean}\n---" if args.question else clean

    # ---- 3. human gate ---------------------------------------------------
    print("\033[1m--- SCRUB REPORT ---\033[0m", file=sys.stderr)
    print(report.render(), file=sys.stderr)

    residual = scrubber.residual_risk(clean)
    if residual:
        print("\n\033[33mResidual proper nouns (advisory — check these):\033[0m", file=sys.stderr)
        print("  " + ", ".join(residual), file=sys.stderr)

    if not args.no_confirm:
        print("\n\033[1m--- EXACT PAYLOAD TO BE TRANSMITTED ---\033[0m", file=sys.stderr)
        print(prompt, file=sys.stderr)
        print("\033[1m--- END PAYLOAD ---\033[0m", file=sys.stderr)
        try:
            if input("\nTransmit to Claude API? [y/N] ").strip().lower() not in ("y", "yes"):
                print("Aborted. Nothing sent.", file=sys.stderr)
                return 0
        except (EOFError, KeyboardInterrupt):
            print("\nAborted. Nothing sent.", file=sys.stderr)
            return 0

    if args.dry_run:
        print(prompt)
        return 0

    # ---- 4. transmit -----------------------------------------------------
    reply = call_claude(prompt, max_tokens=args.max_tokens)

    audit(
        state_dir,
        {
            "ts": datetime.now(UTC).isoformat(),
            "source": source,
            "model": MODEL,
            "payload_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
            "chars_sent": len(prompt),
            "redactions": report.counts,
            "secrets_destroyed": report.secrets_destroyed,
            "residual_flags": len(residual),
        },
    )

    # ---- 5. rehydrate locally --------------------------------------------
    print(vault.rehydrate(reply) if not args.no_rehydrate else reply)
    return 0


def main() -> int:
    p = argparse.ArgumentParser(
        prog="xql-creator",
        description="OCR -> local redaction -> Claude -> local rehydration.",
    )
    src = p.add_mutually_exclusive_group()
    src.add_argument("--image", help="path to an image file")
    src.add_argument("--clipboard", action="store_true", help="OCR the clipboard image")
    src.add_argument("--text", help="skip OCR, scrub this literal text")
    src.add_argument("--stdin", action="store_true", help="skip OCR, scrub stdin")

    p.add_argument("-q", "--question", help="what to ask about the captured text")
    p.add_argument("--policy", default=str(DEFAULT_STATE_DIR / "policy.yaml"))
    p.add_argument("--state-dir", default=str(DEFAULT_STATE_DIR))
    p.add_argument("--ocr-backend", default="auto", choices=["auto", "vision", "tesseract"])
    p.add_argument("--max-tokens", type=int, default=16384)
    p.add_argument("--dry-run", action="store_true", help="scrub and print, never call the API")
    p.add_argument("--no-confirm", action="store_true", help="skip the human gate")
    p.add_argument("--no-rehydrate", action="store_true", help="leave tokens in the reply")
    p.add_argument("--keep-image", action="store_true", help="don't delete the temp capture")
    return run(p.parse_args())


if __name__ == "__main__":
    sys.exit(main())
