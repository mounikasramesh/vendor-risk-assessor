"""Exports the question bank, catalog and samples as JSON for the browser demo."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from vendorguard import catalog, engine  # noqa: E402
from vendorguard.questions import load_bank  # noqa: E402


def demo_data() -> dict:
    bank = load_bank()
    return {
        "questions": [q.model_dump() for q in bank.questions],
        "domains": bank.domains,
        "annex": catalog.ANNEX_A,
        "isms": catalog.ISMS_CLAUSES,
        "why": engine._WHY,
        "compensating": engine._COMPENSATING,
        "titles": engine._TITLES,
        "samples": {p.stem: json.loads(p.read_text()) for p in sorted((ROOT / "samples").glob("*.json"))},
    }


if __name__ == "__main__":
    print(json.dumps(demo_data()))
