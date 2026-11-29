"""
Post-run report. Usage:
    python3 -m sdndos_results.report runs/<run directory>
"""

import argparse
import json
from pathlib import Path

from sdndos_results.live import console, summary, wait_for_key
from sdndos_results.metrics import compute_metrics
from sdndos_results.plots import make_figures
from sdndos_results.reader import load_run


def build_report(run_dir: str | Path) -> tuple[dict, list[Path]]:
    """Compute and save metrics.json and the figures of a given run."""
    data = load_run(run_dir)
    metrics = compute_metrics(data)
    (data.dir / "metrics.json").write_text(json.dumps(metrics, indent=2))
    return metrics, make_figures(data, metrics)


def finish_run(run_dir: Path, interactive: bool) -> None:
    """
    Build the report and show the summary.
    """
    out = console()
    try:
        with out.status("Computing metrics and drawing figures..."):
            metrics, _ = build_report(run_dir)
    except Exception as e:
        out.print(f"*** Couldn't build the report for {run_dir}: {e!r}")
        out.print("*** The run's logs are intact; retry with: python -m sdndos_results.report " + str(run_dir))
        return
    out.print()
    out.print(summary(metrics, run_dir / "figures", prompt=interactive))
    if interactive:
        wait_for_key()


def main():
    parser = argparse.ArgumentParser(description="Rebuild metrics, figures and the summary for a run")
    parser.add_argument("run_dir", help="A directory under runs/")
    parser.add_argument("--no-wait", action="store_true", help="Don't wait for a key after the summary")
    args = parser.parse_args()
    metrics, written = build_report(args.run_dir)
    out = console()
    out.print(summary(metrics, Path(args.run_dir) / "figures", prompt=not args.no_wait))
    for path in written:
        out.print(f"  wrote {path}", style="dim")
    if not args.no_wait:
        wait_for_key()


if __name__ == "__main__":
    main()
