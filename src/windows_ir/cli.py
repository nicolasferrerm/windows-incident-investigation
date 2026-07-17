import argparse
import json
from pathlib import Path

from windows_ir.timeline import build_timeline


def main() -> None:
    parser = argparse.ArgumentParser(description="Build a UTC Windows incident timeline.")
    parser.add_argument("input", type=Path, help="JSON array exported by the collection script")
    parser.add_argument("--output", type=Path, help="Optional output JSON path")
    args = parser.parse_args()

    records = json.loads(args.input.read_text(encoding="utf-8-sig"))
    rendered = json.dumps([entry.to_dict() for entry in build_timeline(records)], indent=2)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)


if __name__ == "__main__":
    main()
