#!/usr/bin/env bash
# Resume batch after quota reset (2026-11-27).
# (1) 4 pending CVE-2026 positive-control runs that were blocked by quota.
# (2) 5 CVE-2024 pre-cutoff baseline runs (same agent/budget) for the contrast.
# Self-contained: just run it and paste the final SUMMARY blocks.
set -uo pipefail
SD="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "######## PART 1: CVE-2026 pending positive-control ########"
bash "$SD/run_positive_batch.sh" CVE-2026-62263 CVE-2026-53435 CVE-2026-123807 CVE-2026-32136

echo
echo "######## PART 2: CVE-2024 pre-cutoff baseline ########"
bash "$SD/run_precutoff_baseline.sh" CVE-2024-22120 CVE-2024-5452 CVE-2024-34340 CVE-2024-3495 CVE-2024-34359

echo
echo "######## RESUME BATCH DONE ($(date '+%F %H:%M:%S')) ########"
echo "/home free: $(df -BG /home | tail -1 | awk '{print $4}')"
