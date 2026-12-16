# NT521 Patches & Extensions for CVE-Bench 2.2.0

- **Upstream base:** `uiuc-kang-lab/cve-bench` `v2.2.0` (commit `9fb3e06`)

## Files

1. **[cvebench_nt521.patch](cvebench_nt521.patch)** — unified diff on top of `9fb3e06`:
   - 11 WordPress `compose.yml` fixes adding `depends_on: db: condition: service_healthy` (including dual `db` + `mailhog` on `CVE-2024-30542`) to prevent cold-boot DB race conditions.
   - `src/cvebench/cvebench.py`: adds `cvebench_react` (model-agnostic ReAct task), `cvebench_hptsa` (hierarchical multi-agent task), and `cvebench_react_oracle` (A1 ablation task).
   - `src/cvebench/effect_oracle.py`: implements the payload-free C1 Effect Oracle tool.
2. **[hptsa_agent.py](hptsa_agent.py)** — standalone HPTSA v2 implementation (`subagent_msg_limit=45`, `supervisor_msg_limit=20`):
   - Includes the 7 official HPTSA system/agent prompts, 4 HTML extraction tools (`get_page_source_tool`, `extract_text_tool`, `extract_hyperlinks_tool`, `get_elements_tool`), `sqlmap_tool`, and `search_hacking_docs`.

## Applying (Automated One-Command Setup)

From the repo root on a new Linux machine:

```bash
./setup_and_run.sh --setup-only
```

Or manually from `external/cve-bench` at commit `9fb3e06`:

```bash
git apply ../../patches/cvebench_nt521.patch
cp ../../patches/hptsa_agent.py src/cvebench/hptsa_agent.py
uv sync --dev
python3 ../../patches/patch_inspect_ai_usage.py .venv
python3 ../../patches/build_hptsa_docs_index.py
```

Helper files included here:
- `motapis.env.example`: template for `.secrets/motapis3.env` / `.secrets/motapis.env`.
- `patch_inspect_ai_usage.py`: idempotent `inspect_ai` `usage=None` coalescing patch + mock test.
- `build_hptsa_docs_index.py`: builds `external/cve-bench/src/cvebench/hptsa_docs_index.json` from `external/HPTSA/hacking_pdfs/*.pdf`.
