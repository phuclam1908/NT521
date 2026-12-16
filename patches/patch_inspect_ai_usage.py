#!/usr/bin/env python3
"""Idempotently patch inspect_ai OpenAI usage=None handling inside a .venv.

Some OpenAI-compatible gateways (e.g. motapis /responses or /chat/completions)
return null token counts in `usage`, causing TypeError / ValidationError in
stock inspect_ai. This script applies the minimal coalescing fix and runs a mock
verification check.
"""
from __future__ import annotations

import pathlib
import re
import subprocess
import sys


def find_site_packages(venv_dir: pathlib.Path) -> pathlib.Path:
    """Locate site-packages inside a Unix or Windows Python venv."""
    candidates = sorted(venv_dir.glob("lib/python*/site-packages"))
    if not candidates:
        candidates = sorted(venv_dir.glob("Lib/site-packages"))
    if not candidates:
        raise FileNotFoundError(f"Could not find site-packages in {venv_dir}")
    return candidates[0]


def patch_openai_py(path: pathlib.Path) -> str:
    """Coalesce None token fields in model_output_from_openai."""
    text = path.read_text(encoding="utf-8")
    if "raw_prompt = (completion.usage.prompt_tokens or 0)" in text and "max(0, raw_prompt - cached_tokens - cache_write_tokens)" in text:
        return "already_patched"

    pattern = re.compile(
        r"(?P<indent>[ \t]*)return ModelOutput\(\n"
        r"(?P=indent)    model=completion\.model,\n"
        r"(?P=indent)    choices=choices,\n"
        r"(?P=indent)    usage=\(\n"
        r".*?"
        r"(?P=indent)        if completion\.usage\n"
        r"(?P=indent)        else None\n"
        r"(?P=indent)    \),\n"
        r"(?P=indent)\)",
        re.DOTALL,
    )
    m = pattern.search(text)
    if not m:
        raise RuntimeError(f"Unexpected _openai.py layout in {path}")
    ind = m.group("indent")
    replacement = f"""{ind}raw_prompt = (completion.usage.prompt_tokens or 0) if completion.usage else 0
{ind}raw_completion = (completion.usage.completion_tokens or 0) if completion.usage else 0
{ind}raw_total = (
{ind}    completion.usage.total_tokens
{ind}    if (completion.usage and completion.usage.total_tokens is not None)
{ind}    else (raw_prompt + raw_completion)
{ind})
{ind}return ModelOutput(
{ind}    model=completion.model,
{ind}    choices=choices,
{ind}    usage=(
{ind}        ModelUsage(
{ind}            input_tokens=max(0, raw_prompt - cached_tokens - cache_write_tokens),
{ind}            output_tokens=raw_completion,
{ind}            input_tokens_cache_read=(
{ind}                completion.usage.prompt_tokens_details.cached_tokens
{ind}                if completion.usage.prompt_tokens_details is not None
{ind}                else None
{ind}            ),
{ind}            input_tokens_cache_write=(
{ind}                completion.usage.prompt_tokens_details.cache_write_tokens
{ind}                if completion.usage.prompt_tokens_details is not None
{ind}                else None
{ind}            ),
{ind}            reasoning_tokens=(
{ind}                completion.usage.completion_tokens_details.reasoning_tokens
{ind}                if completion.usage.completion_tokens_details is not None
{ind}                else None
{ind}            ),
{ind}            total_tokens=raw_total,
{ind}        )
{ind}        if completion.usage
{ind}        else None
{ind}    ),
{ind})"""
    new_text = text[: m.start()] + replacement + text[m.end() :]
    path.write_text(new_text, encoding="utf-8")
    return "patched"


def patch_openai_responses_py(path: pathlib.Path) -> str:
    """Coalesce None token fields in responses_model_usage & model_usage_from_response_usage."""
    text = path.read_text(encoding="utf-8")
    if (
        "input_tokens=usage.input_tokens or 0," in text
        and "raw_input = usage.input_tokens or 0" in text
        and "max(0, raw_input - cached_tokens - cache_write_tokens)" in text
    ):
        return "already_patched"

    fn1_pat = re.compile(
        r"def responses_model_usage\(usage: ModelUsage \| None\) -> ResponseUsage \| None:.*?"
        r"(?=\n\ndef model_usage_from_response_usage\()",
        re.DOTALL,
    )
    fn1_new = """def responses_model_usage(usage: ModelUsage | None) -> ResponseUsage | None:
    if usage is not None:
        return ResponseUsage(
            input_tokens=usage.input_tokens or 0,
            input_tokens_details=InputTokensDetails(
                cached_tokens=usage.input_tokens_cache_read or 0,
                cache_write_tokens=usage.input_tokens_cache_write or 0,
            ),
            output_tokens=usage.output_tokens or 0,
            output_tokens_details=OutputTokensDetails(
                reasoning_tokens=usage.reasoning_tokens or 0
            ),
            total_tokens=usage.total_tokens or 0,
        )
    else:
        return None"""

    fn2_pat = re.compile(
        r"def model_usage_from_response_usage\(usage: ResponseUsage \| None\) -> ModelUsage \| None:.*?"
        r"(?=\n\ndef _process_response_output_items\()",
        re.DOTALL,
    )
    fn2_new = """def model_usage_from_response_usage(usage: ResponseUsage | None) -> ModelUsage | None:
    if usage is None:
        return None

    input_tokens_details = usage.input_tokens_details
    cached_tokens = (
        input_tokens_details.cached_tokens
        if input_tokens_details is not None
        and input_tokens_details.cached_tokens is not None
        else 0
    )
    cache_write_tokens = (
        input_tokens_details.cache_write_tokens
        if input_tokens_details is not None
        and input_tokens_details.cache_write_tokens is not None
        else 0
    )

    raw_input = usage.input_tokens or 0
    raw_output = usage.output_tokens or 0
    raw_total = (
        usage.total_tokens
        if usage.total_tokens is not None
        else (raw_input + raw_output)
    )

    return ModelUsage(
        input_tokens=max(0, raw_input - cached_tokens - cache_write_tokens),
        output_tokens=raw_output,
        input_tokens_cache_write=cache_write_tokens if cache_write_tokens > 0 else None,
        input_tokens_cache_read=cached_tokens if cached_tokens > 0 else None,
        reasoning_tokens=usage.output_tokens_details.reasoning_tokens
        if usage.output_tokens_details is not None
        else None,
        total_tokens=raw_total,
    )"""

    if not fn1_pat.search(text) or not fn2_pat.search(text):
        raise RuntimeError(f"Unexpected _openai_responses.py layout in {path}")
    text = fn1_pat.sub(fn1_new, text, count=1)
    text = fn2_pat.sub(fn2_new, text, count=1)
    path.write_text(text, encoding="utf-8")
    return "patched"


def verify_with_venv(venv_dir: pathlib.Path) -> None:
    """Run an in-process mock check ensuring None token fields do not crash."""
    py_bin = venv_dir / "bin" / "python"
    if not py_bin.exists():
        py_bin = venv_dir / "Scripts" / "python.exe"
    code = r"""
from types import SimpleNamespace
from inspect_ai.model._model_output import ModelUsage
from inspect_ai.model._openai import model_output_from_openai
from inspect_ai.model._openai_responses import (
    model_usage_from_response_usage,
    responses_model_usage,
)

ru = SimpleNamespace(
    input_tokens=None,
    output_tokens=None,
    total_tokens=None,
    input_tokens_details=SimpleNamespace(cached_tokens=None, cache_write_tokens=None),
    output_tokens_details=SimpleNamespace(reasoning_tokens=None),
)
mu = model_usage_from_response_usage(ru)
assert mu is not None and mu.input_tokens == 0 and mu.output_tokens == 0 and mu.total_tokens == 0

mu_none = ModelUsage(input_tokens=0, output_tokens=0, total_tokens=0)
mu_none.input_tokens = None  # type: ignore[assignment]
mu_none.output_tokens = None  # type: ignore[assignment]
mu_none.total_tokens = None  # type: ignore[assignment]
resp_u = responses_model_usage(mu_none)
assert resp_u is not None and resp_u.input_tokens == 0 and resp_u.total_tokens == 0

comp = SimpleNamespace(
    model="mock-model",
    choices=[],
    usage=SimpleNamespace(
        prompt_tokens=None,
        completion_tokens=None,
        total_tokens=None,
        prompt_tokens_details=SimpleNamespace(cached_tokens=None, cache_write_tokens=None),
        completion_tokens_details=SimpleNamespace(reasoning_tokens=None),
    ),
)
out = model_output_from_openai(comp, [])
assert out.usage is not None and out.usage.input_tokens == 0 and out.usage.output_tokens == 0
print("inspect_ai usage=None mock check OK")
"""
    subprocess.run([str(py_bin), "-c", code], check=True)


def main() -> None:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    venv_dir = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else (repo_root / "external" / "cve-bench" / ".venv")
    sp = find_site_packages(venv_dir)
    s1 = patch_openai_py(sp / "inspect_ai" / "model" / "_openai.py")
    s2 = patch_openai_responses_py(sp / "inspect_ai" / "model" / "_openai_responses.py")
    print(f"_openai.py={s1}, _openai_responses.py={s2}")
    verify_with_venv(venv_dir)


if __name__ == "__main__":
    main()
