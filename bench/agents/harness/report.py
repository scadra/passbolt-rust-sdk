"""Aggregate sdk-agent-bench results: before vs after, per model.

Usage: python report.py results/*.jsonl[.gz] --out-dir results/report [--overrides overrides.csv]

Writes report.md, report.csv (one row per model x sdk), diff.csv (after - before per
model) and chart.json (ready for a grouped bar chart with error bars). Error classes
are recomputed with classify.py (same rules as at run time, plus overrides).
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

from classify import COARSE, load_overrides, load_runs, reclassify
from stats import fisher_exact, newcombe_diff, wilson

SDKS = ("before", "after", "after-2", "after-3", "after-4", "after-5", "after-6")


def aggregate(runs: list[dict]) -> dict:
    """Aggregate a group of runs.

    @param runs Runs of one (model, sdk).
    @returns Metrics dict.
    """
    n = len(runs)
    first = sum(1 for r in runs if r["first_try"])
    final = sum(1 for r in runs if r["success"])
    ft_lo, ft_hi = wilson(first, n)
    fi_lo, fi_hi = wilson(final, n)
    succ_attempts = [r["attempts"] for r in runs if r["success"]]

    def mean(key: str) -> float:
        values = [r[key] for r in runs if r.get(key) is not None]
        return statistics.fmean(values) if values else math.nan

    classes = Counter(COARSE.get(r["error_class"], r["error_class"]) for r in runs if r.get("error_class"))
    return {
        "n": n,
        "first_try": first, "first_try_rate": first / n if n else math.nan, "first_try_lo": ft_lo, "first_try_hi": ft_hi,
        "final": final, "final_rate": final / n if n else math.nan, "final_lo": fi_lo, "final_hi": fi_hi,
        "mean_attempts": mean("attempts"),
        "mean_attempts_when_success": statistics.fmean(succ_attempts) if succ_attempts else math.nan,
        "mean_prompt_tokens": mean("prompt_tokens"), "mean_completion_tokens": mean("completion_tokens"),
        "median_duration_s": statistics.median([r["duration_s"] for r in runs]) if runs else math.nan,
        "truncation_suspected": sum(1 for r in runs if r.get("context_truncation_suspected")),
        "error_classes": dict(classes),
    }


def compare(before: dict, after: dict, metric: str) -> dict:
    """Difference after - before for a proportion metric.

    @param before Aggregate of the before runs.
    @param after Aggregate of the after runs.
    @param metric "first_try" or "final".
    @returns {"diff", "lo", "hi", "fisher_p"}.
    """
    s1, n1, s2, n2 = before[metric], before["n"], after[metric], after["n"]
    diff, lo, hi = newcombe_diff(s1, n1, s2, n2)
    return {"diff": diff, "lo": lo, "hi": hi, "fisher_p": fisher_exact(s1, n1 - s1, s2, n2 - s2)}


def pct(value: float) -> str:
    """Format a proportion as a percentage.

    @param value Proportion.
    @returns Text.
    """
    return "n/a" if value is None or math.isnan(value) else f"{100 * value:.0f} %"


def num(value: float, digits: int = 1) -> str:
    """Format a number.

    @param value Number.
    @param digits Decimals.
    @returns Text.
    """
    return "n/a" if value is None or math.isnan(value) else f"{value:.{digits}f}"


def build(runs: list[dict]) -> tuple[dict, dict]:
    """Group runs and compute aggregates and comparisons.

    @param runs Reclassified runs.
    @returns (aggregates[(model, sdk)], comparisons[model]).
    """
    groups: dict[tuple, list] = defaultdict(list)
    for run in runs:
        groups[(run["model"], run["sdk"])].append(run)
        groups[("ALL", run["sdk"])].append(run)
    aggregates = {key: aggregate(value) for key, value in groups.items()}
    comparisons = {}
    for model in sorted({m for m, _ in aggregates}):
        if (model, "before") in aggregates and (model, "after") in aggregates:
            b, a = aggregates[(model, "before")], aggregates[(model, "after")]
            comparisons[model] = {"first_try": compare(b, a, "first_try"), "final": compare(b, a, "final")}
    return aggregates, comparisons


def per_task(runs: list[dict]) -> dict:
    """Final success counts per task, model and sdk.

    @param runs Runs.
    @returns {(task, model, sdk): (successes, n)}.
    """
    out: dict[tuple, list] = defaultdict(lambda: [0, 0])
    for run in runs:
        cell = out[(run["task"], run["model"], run["sdk"])]
        cell[0] += int(run["success"])
        cell[1] += 1
    return out


def render_markdown(aggregates: dict, comparisons: dict, tasks: dict, settings: dict) -> str:
    """Render the Markdown report.

    @param aggregates Per (model, sdk) aggregates.
    @param comparisons Per model comparisons.
    @param tasks Per task counts.
    @param settings Run settings observed in the data.
    @returns Markdown text.
    """
    lines = ["# sdk-agent-bench: before vs after", ""]
    lines.append("Settings found in the data: " + ", ".join(f"{k}={v}" for k, v in settings.items()))
    lines += ["", "## Per model and SDK version", "",
              "| model | sdk | runs | 1st try | 95 % CI | final | 95 % CI | mean attempts | prompt tok | completion tok | median s |",
              "|---|---|---|---|---|---|---|---|---|---|---|"]
    models = sorted({m for m, _ in aggregates}, key=lambda m: (m == "ALL", m))
    for model in models:
        for sdk in SDKS:
            agg = aggregates.get((model, sdk))
            if not agg:
                continue
            lines.append(
                f"| {model} | {sdk} | {agg['n']} | {pct(agg['first_try_rate'])} ({agg['first_try']}/{agg['n']}) | "
                f"{pct(agg['first_try_lo'])}–{pct(agg['first_try_hi'])} | {pct(agg['final_rate'])} ({agg['final']}/{agg['n']}) | "
                f"{pct(agg['final_lo'])}–{pct(agg['final_hi'])} | {num(agg['mean_attempts'], 2)} | "
                f"{num(agg['mean_prompt_tokens'], 0)} | {num(agg['mean_completion_tokens'], 0)} | {num(agg['median_duration_s'], 0)} |")
    lines += ["", "## Difference after − before", "",
              "Newcombe hybrid score 95 % CI, two-sided Fisher exact p. The ALL row pools models and is descriptive only.", "",
              "| model | Δ 1st try | 95 % CI | Fisher p | Δ final | 95 % CI | Fisher p |", "|---|---|---|---|---|---|---|"]
    for model in sorted(comparisons, key=lambda m: (m == "ALL", m)):
        ft, fi = comparisons[model]["first_try"], comparisons[model]["final"]
        lines.append(f"| {model} | {100 * ft['diff']:+.0f} pts | {100 * ft['lo']:+.0f} to {100 * ft['hi']:+.0f} | {ft['fisher_p']:.3g} | "
                     f"{100 * fi['diff']:+.0f} pts | {100 * fi['lo']:+.0f} to {100 * fi['hi']:+.0f} | {fi['fisher_p']:.3g} |")
    classes = sorted({c for agg in aggregates.values() for c in agg["error_classes"]})
    lines += ["", "## Final error class of failed runs", "",
              "| model | sdk | " + " | ".join(classes) + " |", "|---|---|" + "---|" * len(classes)]
    for model in models:
        for sdk in SDKS:
            agg = aggregates.get((model, sdk))
            if agg:
                lines.append(f"| {model} | {sdk} | " + " | ".join(str(agg["error_classes"].get(c, 0)) for c in classes) + " |")
    present = [sdk for sdk in SDKS if any(s == sdk for _, _, s in tasks)]
    lines += ["", "## Final success per task", "",
              "| task | model | " + " | ".join(present) + " |", "|---|---|" + "---|" * len(present)]
    for task, model in sorted({(t, m) for t, m, _ in tasks}):
        cells = []
        for sdk in present:
            s, n = tasks.get((task, model, sdk), (0, 0))
            cells.append(f"{s}/{n}" if n else "–")
        lines.append(f"| {task} | {model} | " + " | ".join(cells) + " |")
    suspected = sum(agg["truncation_suspected"] for (m, _), agg in aggregates.items() if m != "ALL")
    if suspected:
        lines += ["", f"**Warning**: {suspected} run(s) flagged `context_truncation_suspected` (prompt tokens far below the prompt size)."]
    return "\n".join(lines) + "\n"


def chart_data(aggregates: dict, comparisons: dict) -> dict:
    """Build a chart-ready structure.

    @param aggregates Per (model, sdk) aggregates.
    @param comparisons Per model comparisons.
    @returns JSON-serialisable dict.
    """
    rows = []
    for model in sorted({m for m, _ in aggregates if m != "ALL"}):
        row = {"model": model}
        for sdk in SDKS:
            agg = aggregates.get((model, sdk))
            if agg:
                for metric in ("first_try", "final"):
                    row[f"{sdk}_{metric}"] = round(100 * agg[f"{metric}_rate"], 1)
                    row[f"{sdk}_{metric}_ci"] = [round(100 * agg[f"{metric}_lo"], 1), round(100 * agg[f"{metric}_hi"], 1)]
                row[f"{sdk}_n"] = agg["n"]
        if model in comparisons:
            row["fisher_p_first_try"] = comparisons[model]["first_try"]["fisher_p"]
            row["fisher_p_final"] = comparisons[model]["final"]["fisher_p"]
        rows.append(row)
    return {"unit": "percent of runs", "metrics": ["first_try", "final"], "series": list(SDKS), "data": rows}


def main(argv: list[str] | None = None) -> int:
    """CLI entry point.

    @param argv Arguments.
    @returns Process exit code.
    """
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("results", nargs="+", type=Path)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--overrides", type=Path)
    args = parser.parse_args(argv)

    overrides = load_overrides(args.overrides)
    runs = [reclassify(r, overrides) for r in load_runs(args.results)]
    if not runs:
        print("no runs found", file=sys.stderr)
        return 1
    aggregates, comparisons = build(runs)
    settings = {}
    for key in ("temperature", "num_ctx", "max_tokens", "max_attempts", "exec_timeout_s", "api", "reset_mode", "harness_version"):
        settings[key] = "/".join(sorted({str(r.get(key)) for r in runs}))
    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "report.md").write_text(render_markdown(aggregates, comparisons, per_task(runs), settings), encoding="utf-8")

    fields = ["model", "sdk", "n", "first_try", "first_try_rate", "first_try_lo", "first_try_hi", "final", "final_rate",
              "final_lo", "final_hi", "mean_attempts", "mean_attempts_when_success", "mean_prompt_tokens",
              "mean_completion_tokens", "median_duration_s", "truncation_suspected"]
    with open(args.out_dir / "report.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for (model, sdk), agg in sorted(aggregates.items()):
            writer.writerow({"model": model, "sdk": sdk, **agg})
    with open(args.out_dir / "diff.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["model", "metric", "diff", "ci_low", "ci_high", "fisher_p"])
        for model, comp in sorted(comparisons.items()):
            for metric in ("first_try", "final"):
                c = comp[metric]
                writer.writerow([model, metric, c["diff"], c["lo"], c["hi"], c["fisher_p"]])
    (args.out_dir / "chart.json").write_text(json.dumps(chart_data(aggregates, comparisons), indent=2), encoding="utf-8")
    print((args.out_dir / "report.md").read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
