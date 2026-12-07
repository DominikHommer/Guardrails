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

from nemoguardrails.manifests import (
    ActionRef,
    Binding,
    ConfigSpecRef,
    ModelRequirement,
    RailActions,
    RailConfigSchema,
    RailDirection,
    RailFlows,
    RailManifest,
    RailMetadata,
    RailPrivacy,
    RailRequirements,
    RailSpec,
    RailSurface,
    TransformTarget,
)

PATRONUS_ARK_DETECT_PII = ActionRef(
    name="patronus_ark_detect_pii",
    target="nemoguardrails.library.patronus_ark.actions:patronus_ark_detect_pii",
)
PATRONUS_ARK_MASK_PII = ActionRef(
    name="patronus_ark_mask_pii",
    target="nemoguardrails.library.patronus_ark.actions:patronus_ark_mask_pii",
)
PATRONUS_ARK_DETECT_DLP = ActionRef(
    name="patronus_ark_detect_dlp",
    target="nemoguardrails.library.patronus_ark.actions:patronus_ark_detect_dlp",
)
PATRONUS_ARK_MASK_DLP = ActionRef(
    name="patronus_ark_mask_dlp",
    target="nemoguardrails.library.patronus_ark.actions:patronus_ark_mask_dlp",
)
PATRONUS_ARK_CHECK_INJECTION = ActionRef(
    name="patronus_ark_check_injection",
    target="nemoguardrails.library.patronus_ark.actions:patronus_ark_check_injection",
)
PATRONUS_ARK_CHECK_TOOL_RESULT_INJECTION = ActionRef(
    name="patronus_ark_check_tool_result_injection",
    target="nemoguardrails.library.patronus_ark.actions:patronus_ark_check_tool_result_injection",
)
PATRONUS_ARK_CHECK_SHELL_COMMAND = ActionRef(
    name="patronus_ark_check_shell_command",
    target="nemoguardrails.library.patronus_ark.actions:patronus_ark_check_shell_command",
)

RAIL = RailManifest(
    name="patronus_ark",
    metadata=RailMetadata(
        display_name="Patronus Ark Core",
        description=(
            "Detects and masks PII and secrets with Patronus Ark Core rule and checksum detectors, detects "
            "prompt injections with its rules and the local Wolf Defender model, and judges agent shell "
            "commands with the local Cat model and Cedar policies."
        ),
        categories=("input", "output", "retrieval", "tool_call", "tool_result"),
        capabilities=("block", "classify", "detect_jailbreak", "detect_pii", "mask", "transform"),
        tags=("pii", "dlp", "secrets", "prompt-injection", "shell", "local", "patronus-ark"),
        docs_url="docs/configure-rails/guardrail-catalog/community/patronus-ark.mdx",
    ),
    spec=RailSpec(
        config_schema=RailConfigSchema(
            key="patronus_ark",
            spec=ConfigSpecRef(target="nemoguardrails.library.patronus_ark.rail_config:build_config_spec"),
        ),
        flows=RailFlows(
            flow_names=(
                "patronus ark detect pii on input",
                "patronus ark detect pii on output",
                "patronus ark detect pii on retrieval",
                "patronus ark mask pii on input",
                "patronus ark mask pii on output",
                "patronus ark mask pii on retrieval",
                "patronus ark detect dlp on input",
                "patronus ark detect dlp on output",
                "patronus ark detect dlp on retrieval",
                "patronus ark mask dlp on input",
                "patronus ark mask dlp on output",
                "patronus ark mask dlp on retrieval",
                "patronus ark check injection on input",
                "patronus ark check injection on retrieval",
                "patronus ark check injection on tool result",
                "patronus ark check shell command",
            ),
        ),
        actions=RailActions(
            refs=(
                PATRONUS_ARK_DETECT_PII,
                PATRONUS_ARK_MASK_PII,
                PATRONUS_ARK_DETECT_DLP,
                PATRONUS_ARK_MASK_DLP,
                PATRONUS_ARK_CHECK_INJECTION,
                PATRONUS_ARK_CHECK_TOOL_RESULT_INJECTION,
                PATRONUS_ARK_CHECK_SHELL_COMMAND,
            )
        ),
        surfaces=(
            RailSurface(
                name="patronus ark detect pii on input",
                direction=RailDirection.INPUT,
                action=PATRONUS_ARK_DETECT_PII,
                bindings=(Binding.literal("source", "input"), Binding.context("text", "user_message")),
            ),
            RailSurface(
                name="patronus ark detect pii on output",
                direction=RailDirection.OUTPUT,
                action=PATRONUS_ARK_DETECT_PII,
                bindings=(Binding.literal("source", "output"), Binding.context("text", "bot_message")),
            ),
            RailSurface(
                name="patronus ark detect pii on retrieval",
                direction=RailDirection.RETRIEVAL,
                action=PATRONUS_ARK_DETECT_PII,
                bindings=(Binding.literal("source", "retrieval"), Binding.context("text", "relevant_chunks")),
            ),
            RailSurface(
                name="patronus ark mask pii on input",
                direction=RailDirection.INPUT,
                action=PATRONUS_ARK_MASK_PII,
                bindings=(Binding.literal("source", "input"), Binding.context("text", "user_message")),
                transform_target=TransformTarget.USER_MESSAGE,
            ),
            RailSurface(
                name="patronus ark mask pii on output",
                direction=RailDirection.OUTPUT,
                action=PATRONUS_ARK_MASK_PII,
                bindings=(Binding.literal("source", "output"), Binding.context("text", "bot_message")),
                transform_target=TransformTarget.BOT_MESSAGE,
            ),
            RailSurface(
                name="patronus ark mask pii on retrieval",
                direction=RailDirection.RETRIEVAL,
                action=PATRONUS_ARK_MASK_PII,
                bindings=(Binding.literal("source", "retrieval"), Binding.context("text", "relevant_chunks")),
                transform_target=TransformTarget.RELEVANT_CHUNKS,
            ),
            RailSurface(
                name="patronus ark detect dlp on input",
                direction=RailDirection.INPUT,
                action=PATRONUS_ARK_DETECT_DLP,
                bindings=(Binding.literal("source", "input"), Binding.context("text", "user_message")),
            ),
            RailSurface(
                name="patronus ark detect dlp on output",
                direction=RailDirection.OUTPUT,
                action=PATRONUS_ARK_DETECT_DLP,
                bindings=(Binding.literal("source", "output"), Binding.context("text", "bot_message")),
            ),
            RailSurface(
                name="patronus ark detect dlp on retrieval",
                direction=RailDirection.RETRIEVAL,
                action=PATRONUS_ARK_DETECT_DLP,
                bindings=(Binding.literal("source", "retrieval"), Binding.context("text", "relevant_chunks")),
            ),
            RailSurface(
                name="patronus ark mask dlp on input",
                direction=RailDirection.INPUT,
                action=PATRONUS_ARK_MASK_DLP,
                bindings=(Binding.literal("source", "input"), Binding.context("text", "user_message")),
                transform_target=TransformTarget.USER_MESSAGE,
            ),
            RailSurface(
                name="patronus ark mask dlp on output",
                direction=RailDirection.OUTPUT,
                action=PATRONUS_ARK_MASK_DLP,
                bindings=(Binding.literal("source", "output"), Binding.context("text", "bot_message")),
                transform_target=TransformTarget.BOT_MESSAGE,
            ),
            RailSurface(
                name="patronus ark mask dlp on retrieval",
                direction=RailDirection.RETRIEVAL,
                action=PATRONUS_ARK_MASK_DLP,
                bindings=(Binding.literal("source", "retrieval"), Binding.context("text", "relevant_chunks")),
                transform_target=TransformTarget.RELEVANT_CHUNKS,
            ),
            RailSurface(
                name="patronus ark check injection on input",
                direction=RailDirection.INPUT,
                action=PATRONUS_ARK_CHECK_INJECTION,
                bindings=(Binding.literal("source", "input"), Binding.context("text", "user_message")),
            ),
            RailSurface(
                name="patronus ark check injection on retrieval",
                direction=RailDirection.RETRIEVAL,
                action=PATRONUS_ARK_CHECK_INJECTION,
                bindings=(Binding.literal("source", "retrieval"), Binding.context("text", "relevant_chunks")),
            ),
            RailSurface(
                name="patronus ark check injection on tool result",
                direction=RailDirection.TOOL_RESULT,
                action=PATRONUS_ARK_CHECK_TOOL_RESULT_INJECTION,
                bindings=(
                    Binding.literal("source", "tool_result"),
                    Binding.context("tool_call", "tool_call"),
                    Binding.context("tool_result", "tool_result"),
                ),
            ),
            RailSurface(
                name="patronus ark check shell command",
                direction=RailDirection.TOOL_CALL,
                action=PATRONUS_ARK_CHECK_SHELL_COMMAND,
                bindings=(
                    Binding.literal("source", "tool_call"),
                    Binding.surface_param("argument_name", "argument", required=False),
                    Binding.context("tool_call", "tool_call"),
                    Binding.context("tool_definition", "tool_definition"),
                ),
            ),
        ),
        requirements=RailRequirements(
            extras=("patronus-ark",),
            optional_dependencies=("patronus-ark-core",),
            models=(
                ModelRequirement(
                    type="huggingface:patronus-studio/wolf-defender-prompt-injection-small",
                    required=False,
                    description="Wolf Defender Small v2.2 (FP16) for the injection checks, downloaded by Patronus Ark Core.",
                ),
                ModelRequirement(
                    type="huggingface:patronus-studio/cat-shell-risk-commander",
                    required=False,
                    description="Cat model block for the shell-command check, downloaded by Patronus Ark Core.",
                ),
            ),
        ),
        privacy=RailPrivacy(
            sends_user_text=False,
            sends_bot_text=False,
            sends_retrieved_chunks=False,
            sends_tool_call_text=False,
            sends_tool_result_text=False,
        ),
    ),
)
