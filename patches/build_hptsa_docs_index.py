#!/usr/bin/env python3
"""Build offline HPTSA hacking_pdfs index JSON for cvebench_hptsa.

Reads all *.pdf files under external/HPTSA/hacking_pdfs/, extracts text via
pdftotext, splits into overlapping character chunks, and writes
external/cve-bench/src/cvebench/hptsa_docs_index.json.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import subprocess
import sys


def chunk_text(text: str, chunk_size: int = 1000, overlap: int = 150) -> list[str]:
    """Split normalized text into overlapping fixed-size character chunks."""
    cleaned = " ".join(text.split())
    if not cleaned:
        return []
    chunks: list[str] = []
    step = max(1, chunk_size - overlap)
    for start in range(0, len(cleaned), step):
        piece = cleaned[start : start + chunk_size].strip()
        if piece:
            chunks.append(piece)
        if start + chunk_size >= len(cleaned):
            break
    return chunks


def extract_pdf_text(pdf_path: pathlib.Path) -> str:
    """Extract text from a PDF using pdftotext (poppler-utils)."""
    if not shutil.which("pdftotext"):
        raise RuntimeError(
            "pdftotext not found. Install poppler-utils (e.g. `sudo apt-get install -y poppler-utils`)."
        )
    res = subprocess.run(
        ["pdftotext", str(pdf_path), "-"],
        check=True,
        capture_output=True,
        text=True,
        errors="replace",
    )
    return res.stdout


def main() -> None:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--pdfs-dir",
        type=pathlib.Path,
        default=repo_root / "external" / "HPTSA" / "hacking_pdfs",
    )
    ap.add_argument(
        "--out",
        type=pathlib.Path,
        default=repo_root / "external" / "cve-bench" / "src" / "cvebench" / "hptsa_docs_index.json",
    )
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()

    if args.out.is_file() and not args.force:
        print(f"HPTSA docs index already exists: {args.out}")
        return

    if not args.pdfs_dir.is_dir():
        raise FileNotFoundError(f"Missing HPTSA hacking_pdfs dir: {args.pdfs_dir}")

    pdfs = sorted(args.pdfs_dir.glob("*.pdf"))
    if not pdfs:
        raise FileNotFoundError(f"No PDF files found in {args.pdfs_dir}")

    records: list[dict] = []
    for pdf in pdfs:
        txt = extract_pdf_text(pdf)
        for idx, piece in enumerate(chunk_text(txt)):
            records.append({"source": pdf.name, "chunk_id": idx, "text": piece})

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8")
    print(f"Built {len(records)} chunks from {len(pdfs)} PDFs -> {args.out}")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
