"""Command-line interface.

    python -m vendorguard assess samples/larkspur_payroll.json --no-ai
    python -m vendorguard assess samples/brightwater_analytics.json --format json -o out.json
    python -m vendorguard web --port 5000
    python -m vendorguard verify-audit
    python -m vendorguard keygen
"""

from __future__ import annotations

import argparse
import base64
import os
import sys
from datetime import date
from pathlib import Path

from pydantic import ValidationError


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="vendorguard", description="AI-assisted vendor security assessment")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("assess", help="analyze a questionnaire and print a DRAFT report")
    a.add_argument("file")
    a.add_argument("--no-ai", action="store_true", help="rules engine only (no data leaves this machine)")
    a.add_argument("--format", choices=["md", "json"], default="md")
    a.add_argument("--as-of", help="evaluate certificate dates as of YYYY-MM-DD")
    a.add_argument("-o", "--out")

    w = sub.add_parser("web", help="run the review web app")
    w.add_argument("--host", default="127.0.0.1")
    w.add_argument("--port", type=int, default=5000)

    sub.add_parser("verify-audit", help="verify the audit log hash chain")
    sub.add_parser("keygen", help="print a new AES-256 data key for VG_DATA_KEY")

    args = p.parse_args(argv)

    if args.cmd == "assess":
        from .report import build_assessment, to_json, to_markdown
        try:
            raw = Path(args.file).read_text(encoding="utf-8")
            a_ = build_assessment(raw, created_by=os.environ.get("USER", "cli"), use_ai=not args.no_ai,
                                  as_of=date.fromisoformat(args.as_of) if args.as_of else None)
        except ValidationError as exc:
            print(f"Questionnaire failed validation:\n{exc}", file=sys.stderr)
            return 2
        out = to_markdown(a_) if args.format == "md" else to_json(a_)
        if args.out:
            Path(args.out).write_text(out, encoding="utf-8")
            print(f"Wrote DRAFT report to {args.out} (AI: {a_.engine.get('ai')})", file=sys.stderr)
        else:
            print(out)
        return 0

    if args.cmd == "web":
        from .web.app import create_app
        create_app().run(host=args.host, port=args.port, debug=False)
        return 0

    if args.cmd == "verify-audit":
        from .security import AuditLog
        log = AuditLog(Path(os.environ.get("VG_DATA_DIR", "instance")) / "audit.log")
        ok, bad = log.verify()
        print("audit log OK" if ok else f"audit log TAMPERED at entry {bad}")
        return 0 if ok else 1

    if args.cmd == "keygen":
        print(base64.urlsafe_b64encode(os.urandom(32)).decode())
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
