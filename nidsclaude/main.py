"""
NIDS — main CLI entry point.

Commands
--------
  train       Train the model from scratch
  predict     Run real-time, batch, or interactive inference

Examples
--------
# Train with all data (takes a few minutes on full dataset):
    python main.py train

# Quick experiment using 30 000 samples per class:
    python main.py train --max-samples 30000

# Real-time prediction (8 feature values, comma-separated):
    python main.py predict --mode realtime \\
        --features "3,2,0,4000000,666666.67,9,0,3"

# Batch prediction on a CSV file:
    python main.py predict --mode batch \\
        --input MachineLearningCVE/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv \\
        --output results.csv

# Interactive (prompt-driven) real-time mode:
    python main.py predict --mode interactive
"""

import argparse
import sys


# ---------------------------------------------------------------------------
# Sub-command handlers
# ---------------------------------------------------------------------------

def cmd_train(args: argparse.Namespace) -> None:
    from train import train
    train(
        max_samples_per_class=args.max_samples,
        epochs=args.epochs,
        batch_size=args.batch_size,
        learning_rate=args.lr,
    )


def cmd_predict(args: argparse.Namespace) -> None:
    from predict import run_realtime, run_batch, run_interactive

    if args.mode == "realtime":
        if not args.features:
            sys.exit("Error: --features is required for realtime mode.\n"
                     "Example: --features \"3,2,0,4000000,666666.67,9,0,3\"")
        run_realtime(args.features)

    elif args.mode == "batch":
        if not args.input:
            sys.exit("Error: --input is required for batch mode.")
        run_batch(args.input, args.output)

    else:
        run_interactive()


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nids",
        description="Network Intrusion Detection System — Keras / CIC-IDS-2017",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    sub.required = True

    # ── train ──────────────────────────────────────────────────────────────
    p_train = sub.add_parser("train", help="Train the NIDS model")
    p_train.add_argument(
        "--max-samples", type=int, default=None, metavar="N",
        help="Cap each class at N samples (default: all data)",
    )
    p_train.add_argument("--epochs",     type=int,   default=50,   help="Max training epochs (default 50)")
    p_train.add_argument("--batch-size", type=int,   default=1024, help="Mini-batch size (default 1024)")
    p_train.add_argument("--lr",         type=float, default=1e-3, help="Adam learning rate (default 0.001)")
    p_train.set_defaults(func=cmd_train)

    # ── predict ────────────────────────────────────────────────────────────
    p_pred = sub.add_parser("predict", help="Run inference (real-time, batch, or interactive)")
    p_pred.add_argument(
        "--mode",
        choices=["realtime", "batch", "interactive"],
        default="interactive",
        help=(
            "realtime    — pass 8 values via --features\n"
            "batch       — run over a CSV via --input\n"
            "interactive — prompt-driven entry (default)"
        ),
    )
    p_pred.add_argument(
        "--features", type=str,
        help="8 comma-separated feature values (realtime mode)",
    )
    p_pred.add_argument(
        "--input", type=str,
        help="Input CSV file path (batch mode)",
    )
    p_pred.add_argument(
        "--output", type=str, default=None,
        help="Output CSV file path for batch results (optional)",
    )
    p_pred.set_defaults(func=cmd_predict)

    return parser


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)
