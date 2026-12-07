# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""PII, DLP, prompt-injection and shell-command checks with Patronus Ark Core.

Patronus Ark Core (``patronus-ark-core``, MIT OR Apache-2.0) runs native, rule- and
checksum-based detectors in process; they need no model download and no network call. The
injection check can also run the Wolf Defender model (FP16) and the shell check runs the Cat model
(both Apache-2.0) locally; Patronus Ark Core downloads them once, on first use, unless
``download: never`` is set.
"""

import asyncio
import json
import logging
import os
import threading
from functools import lru_cache
from typing import Any, Dict, List, Optional

from nemoguardrails import RailsConfig
from nemoguardrails.actions import action
from nemoguardrails.actions.rail_outcome import RailOutcome, TransformTarget
from nemoguardrails.guardrails.tool_schema import Tool, ToolResult, scope_arguments, tool_call_validation
from nemoguardrails.rails.llm.config import PatronusArkConfig, PatronusArkInjectionConfig, PatronusArkShellConfig
from nemoguardrails.types import ToolCall

log = logging.getLogger(__name__)

_VALID_SOURCES = ("input", "output", "retrieval")
_TARGET_BY_SOURCE = {
    "input": TransformTarget.USER_MESSAGE,
    "output": TransformTarget.BOT_MESSAGE,
    "retrieval": TransformTarget.RELEVANT_CHUNKS,
}


def _import_scanner() -> Any:
    try:
        from patronus_ark_core import Scanner
    except ImportError as e:
        raise ImportError(
            "Could not import patronus_ark_core, please install patronus-ark-core with "
            '`pip install "nemoguardrails[patronus-ark]"`.'
        ) from e
    return Scanner


@lru_cache(maxsize=16)
def _get_scanner(scanner_config_json: str) -> Any:
    """Create one Patronus Ark Core scanner per distinct scanner configuration.

    With ``"download": "missing"`` in the configuration, Patronus Ark Core downloads a missing model when the
    scanner is built.
    """
    return _import_scanner()(json.loads(scanner_config_json))


# A scanner runs one scan at a time (it raises ScannerBusyError otherwise). Model-backed scans take
# milliseconds, so they run in a worker thread, serialized per scanner.
_scanner_locks: Dict[int, threading.Lock] = {}
_scanner_locks_guard = threading.Lock()


def _locked_call(scanner: Any, method: str, *args: Any, **kwargs: Any) -> Any:
    with _scanner_locks_guard:
        lock = _scanner_locks.setdefault(id(scanner), threading.Lock())
    with lock:
        return getattr(scanner, method)(*args, **kwargs)


def _default_model_path(*parts: str) -> str:
    cache = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(cache, "nemoguardrails", "patronus_ark", *parts)


def _native_scanner(category: str, mode: str, rules: Dict[str, bool]) -> Any:
    scanner_config: Dict[str, Any] = {"categories": [category], f"{category}_mode": mode}
    if rules:
        scanner_config["rules"] = rules
    return _get_scanner(json.dumps(scanner_config, sort_keys=True))


def _ark_config(config: RailsConfig, source: str) -> PatronusArkConfig:
    if source not in _VALID_SOURCES:
        raise ValueError(
            f"Patronus Ark can only be defined in the following flows: {list(_VALID_SOURCES)}. "
            f"The current flow, '{source}', is not allowed."
        )
    return getattr(config.rails.config, "patronus_ark")


def _find_spans(
    category: str, text: str, mode: str, rules: Dict[str, bool], entities: List[str], *, spanless: bool = False
) -> List[Dict[str, Any]]:
    """Return non-overlapping ``{label, start, end}`` spans of one native category, sorted by start.

    With ``spanless``, a finding that carries no evidence span (a detector that classifies the whole
    text) is returned as a span covering nothing (``start == end == 0``), so detection still sees it.
    """
    if not text:
        return []
    report = _native_scanner(category, mode, rules).scan(text)

    wanted = {entity.upper() for entity in entities}
    spans = []
    for result in report["native"]:
        if result["category"] != category:
            continue
        evidence = result.get("evidence_spans") or []
        for span in evidence:
            label = span["label"].upper()
            if wanted and label not in wanted:
                continue
            spans.append({"label": label, "start": span["start_char"], "end": span["end_char"]})
        label = str(result.get("class_name", "safe")).upper()
        if spanless and not evidence and label != "SAFE" and (not wanted or label in wanted):
            spans.append({"label": label, "start": 0, "end": 0})

    # Keep the first (longest) span of every group of overlapping spans.
    spans.sort(key=lambda s: (s["start"], -s["end"]))
    merged: List[Dict[str, Any]] = []
    for span in spans:
        if merged and span["start"] < merged[-1]["end"] and span["end"] > span["start"]:
            merged[-1]["end"] = max(merged[-1]["end"], span["end"])
            continue
        merged.append(span)
    return merged


def _mask_text(text: str, spans: List[Dict[str, Any]]) -> str:
    """Replace every span with a ``[LABEL]`` placeholder."""
    parts = []
    position = 0
    for span in spans:
        if span["end"] <= span["start"]:
            continue
        parts.append(text[position : span["start"]])
        parts.append(f"[{span['label']}]")
        position = span["end"]
    parts.append(text[position:])
    return "".join(parts)


def _detect_outcome(spans: List[Dict[str, Any]], flag: str) -> RailOutcome:
    metadata = {flag: bool(spans), "labels": sorted({span["label"] for span in spans})}
    if spans:
        return RailOutcome.block(metadata=metadata)
    return RailOutcome.allow(metadata=metadata)


def _mask_outcome(source: str, text: str, spans: List[Dict[str, Any]]) -> RailOutcome:
    masked_text = _mask_text(text, spans) if text else text
    metadata = {"source": source, "text": text, "masked_text": masked_text}
    if masked_text != text:
        return RailOutcome.transform([(_TARGET_BY_SOURCE[source], masked_text)], metadata=metadata)
    return RailOutcome.allow(metadata=metadata)


def _find_pii(text: str, config: RailsConfig, source: str) -> List[Dict[str, Any]]:
    ark_config = _ark_config(config, source)
    entities = getattr(ark_config.pii, source).entities
    return _find_spans("pii", text, ark_config.pii.mode, ark_config.rules, entities)


@action(is_system_action=True)
async def patronus_ark_detect_pii(source: str, text: str, config: RailsConfig, **kwargs) -> RailOutcome:
    """Checks whether the provided text contains PII using Patronus Ark Core.

    Args:
        source: The source for the text, i.e. "input", "output", "retrieval".
        text: The text to check.
        config: The rails configuration object.

    Returns:
        RailOutcome.block() if PII is detected, RailOutcome.allow() otherwise.
    """
    return _detect_outcome(_find_pii(text, config, source), "has_pii")


@action(is_system_action=True)
async def patronus_ark_mask_pii(source: str, text: str, config: RailsConfig, **kwargs) -> RailOutcome:
    """Masks PII in the provided text using Patronus Ark Core.

    Args:
        source: The source for the text, i.e. "input", "output", "retrieval".
        text: The text to mask.
        config: The rails configuration object.

    Returns:
        RailOutcome.transform() with the masked text if it changed, RailOutcome.allow() otherwise.
    """
    return _mask_outcome(source, text, _find_pii(text, config, source))


def _find_dlp(text: str, config: RailsConfig, source: str, *, spanless: bool) -> List[Dict[str, Any]]:
    ark_config = _ark_config(config, source)
    entities = getattr(ark_config.dlp, source).entities
    return _find_spans("dlp", text, ark_config.dlp.mode, ark_config.rules, entities, spanless=spanless)


@action(is_system_action=True)
async def patronus_ark_detect_dlp(source: str, text: str, config: RailsConfig, **kwargs) -> RailOutcome:
    """Checks whether the provided text contains secrets or other DLP findings using Patronus Ark Core.

    Args:
        source: The source for the text, i.e. "input", "output", "retrieval".
        text: The text to check.
        config: The rails configuration object.

    Returns:
        RailOutcome.block() if a finding is detected, RailOutcome.allow() otherwise.
    """
    return _detect_outcome(_find_dlp(text, config, source, spanless=True), "has_dlp_finding")


@action(is_system_action=True)
async def patronus_ark_mask_dlp(source: str, text: str, config: RailsConfig, **kwargs) -> RailOutcome:
    """Masks secrets and other DLP findings in the provided text using Patronus Ark Core.

    Findings without an evidence span cannot be masked; use the detection flow to block them.

    Args:
        source: The source for the text, i.e. "input", "output", "retrieval".
        text: The text to mask.
        config: The rails configuration object.

    Returns:
        RailOutcome.transform() with the masked text if it changed, RailOutcome.allow() otherwise.
    """
    return _mask_outcome(source, text, _find_dlp(text, config, source, spanless=False))


def _injection_scanner(injection: PatronusArkInjectionConfig, rules: Dict[str, bool]) -> Any:
    scanner_config: Dict[str, Any] = {"categories": ["injection"]}
    if not injection.native:
        scanner_config["models"] = {"native:injection_l1": False}
    if rules:
        scanner_config["rules"] = rules
    if injection.wolf.enabled:
        wolf = injection.wolf
        # Wolf Defender Small v2.2 as FP16, which gives the same scores on every CPU.
        scanner_config["wolf"] = {
            "bundle_dir": wolf.bundle_dir or _default_model_path("wolf"),
            "threshold": wolf.threshold,
            "model": "small",
            "precision": "fp16",
        }
        scanner_config["download"] = wolf.download
    return _get_scanner(json.dumps(scanner_config, sort_keys=True))


def _check_injection_sync(text: str, injection: PatronusArkInjectionConfig, rules: Dict[str, bool]) -> Dict[str, Any]:
    if not text:
        return {"is_injection": False, "native": [], "wolf_probability": None}
    scanner = _injection_scanner(injection, rules)
    report = _locked_call(scanner, "scan", text)
    native = sorted(
        {
            str(r.get("class_name"))
            for r in report["native"]
            if r["category"] == "injection" and str(r.get("class_name", "safe")) != "safe"
        }
    )
    wolf = report.get("wolf")
    wolf_matched = bool(wolf and wolf.get("matched"))
    return {
        "is_injection": bool(native) or wolf_matched,
        "native": native,
        "wolf_probability": wolf.get("attack_probability") if wolf else None,
    }


async def _check_injection(text: str, config: RailsConfig) -> RailOutcome:
    ark_config: PatronusArkConfig = getattr(config.rails.config, "patronus_ark")
    result = await asyncio.to_thread(_check_injection_sync, text, ark_config.injection, ark_config.rules)
    if result["is_injection"]:
        return RailOutcome.block(metadata=result)
    return RailOutcome.allow(metadata=result)


@action(is_system_action=True)
async def patronus_ark_check_injection(source: str, text: str, config: RailsConfig, **kwargs) -> RailOutcome:
    """Checks whether the provided text contains a prompt injection using Patronus Ark Core.

    Runs the native injection rules and, unless switched off, the local Wolf Defender model.

    Args:
        source: The source for the text, i.e. "input" or "retrieval".
        text: The text to check.
        config: The rails configuration object.

    Returns:
        RailOutcome.block() if an injection is detected, RailOutcome.allow() otherwise.
    """
    if source not in ("input", "retrieval"):
        raise ValueError(
            f"Patronus Ark injection checks can only be defined on input and retrieval flows, not '{source}'."
        )
    return await _check_injection(text, config)


@action(is_system_action=True)
async def patronus_ark_check_tool_result_injection(
    source: str,
    tool_call: ToolCall,
    tool_result: ToolResult,
    config: RailsConfig,
    **kwargs,
) -> RailOutcome:
    """Checks a tool result for an indirect prompt injection using Patronus Ark Core.

    Args:
        source: Fixed per surface, always "tool_result".
        tool_call: The prior call this result answers.
        tool_result: The tool result to check.
        config: The rails configuration object.

    Returns:
        RailOutcome.block() if an injection is detected, RailOutcome.allow() otherwise.
    """
    if source != "tool_result":
        raise ValueError("source must be 'tool_result'")
    content = tool_result.content
    text = content if isinstance(content, str) else json.dumps(content)
    return await _check_injection(text, config)


def _shell_scanner(shell: PatronusArkShellConfig) -> Any:
    shell_config: Dict[str, Any] = {"block_path": shell.block_path or _default_model_path("cat", "block.safetensors")}
    if shell.policy_dirs:
        shell_config["policy_dirs"] = list(shell.policy_dirs)
    if shell.allowlist:
        shell_config["allowlist"] = dict(shell.allowlist)
    # The scanner needs one text category even though this one only answers shell_verdict().
    scanner_config = {"categories": ["pii"], "shell": shell_config, "download": shell.download}
    return _get_scanner(json.dumps(scanner_config, sort_keys=True))


def _shell_command(arguments: dict, argument_name: Optional[str]) -> str:
    """The command string of a tool call: the scoped argument, or the call's only string argument."""
    scoped = scope_arguments(arguments, argument_name)
    strings = [value for value in scoped.values() if isinstance(value, str)]
    if len(strings) != 1:
        raise ValueError(
            "Patronus Ark could not tell which argument holds the shell command; "
            "name it with $argument=, for example 'patronus ark check shell command $argument=command'."
        )
    return strings[0]


@action(is_system_action=True)
@tool_call_validation
async def patronus_ark_check_shell_command(
    source: str,
    tool_call: ToolCall,
    tool_definition: Optional[Tool],
    config: RailsConfig,
    argument_name: Optional[str] = None,
    **kwargs,
) -> RailOutcome:
    """Checks the shell command of a tool call with Patronus Ark Core's Cat model and Cedar policies.

    Args:
        source: Fixed per surface, always "tool_call".
        tool_call: The tool call to check.
        tool_definition: The declared tool, used only by @tool_call_validation.
        config: The rails configuration object.
        argument_name: The argument holding the command, from `$argument=` on the flow. Absent, the call's
            only string argument is used.

    Returns:
        RailOutcome.block() for a 'block' verdict and, unless ask_action is 'allow', for an 'ask' verdict;
        RailOutcome.allow() otherwise.
    """
    if source != "tool_call":
        raise ValueError("source must be 'tool_call'")
    ark_config: PatronusArkConfig = getattr(config.rails.config, "patronus_ark")
    command = _shell_command(tool_call.function.arguments, argument_name)
    scanner = await asyncio.to_thread(_shell_scanner, ark_config.shell)
    verdict = await asyncio.to_thread(_locked_call, scanner, "shell_verdict", command)
    metadata = {
        "decision": verdict["decision"],
        "score": verdict["score"],
        "policies": [policy["id"] for policy in verdict.get("policies", [])],
        "tool": tool_call.function.name or tool_call.type,
    }
    blocked = verdict["decision"] == "block" or (
        verdict["decision"] == "ask" and ark_config.shell.ask_action == "block"
    )
    if blocked:
        return RailOutcome.block(metadata=metadata)
    return RailOutcome.allow(metadata=metadata)
