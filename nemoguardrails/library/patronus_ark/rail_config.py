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

from typing import Dict, List, Literal, Optional

from nemoguardrails.manifests.config_schema import (
    Field,
    RailConfigBaseModel,
    RailConfigSpec,
    model_validator,
    rail_field,
)

ScanMode = Literal["strict", "balanced", "recall"]


class PatronusArkEntityOptions(RailConfigBaseModel):
    """Labels a detector acts on in one direction."""

    model_config = {"extra": "forbid"}

    entities: List[str] = Field(
        default_factory=list,
        description=(
            "Patronus Ark Core labels to act on (for example 'EMAIL', 'IBAN'). "
            "An empty list acts on every label the detector reports."
        ),
    )


class PatronusArkPiiConfig(RailConfigBaseModel):
    """PII detection with Patronus Ark Core."""

    model_config = {"extra": "forbid"}

    mode: ScanMode = Field(
        default="balanced",
        description=(
            "'strict' reports rule matches only, 'balanced' also reports checksum-valid values without a "
            "field name, 'recall' reports the widest set of candidates."
        ),
    )
    input: PatronusArkEntityOptions = Field(
        default_factory=PatronusArkEntityOptions, description="Labels to act on in the user input."
    )
    output: PatronusArkEntityOptions = Field(
        default_factory=PatronusArkEntityOptions, description="Labels to act on in the bot output."
    )
    retrieval: PatronusArkEntityOptions = Field(
        default_factory=PatronusArkEntityOptions, description="Labels to act on in the retrieved chunks."
    )


class PatronusArkDlpConfig(RailConfigBaseModel):
    """Detection of secrets and other data-loss-prevention findings with Patronus Ark Core."""

    model_config = {"extra": "forbid"}

    mode: ScanMode = Field(
        default="strict",
        description=(
            "'strict' reports values whose format and structure check out, 'balanced' also scores matches "
            "by their context, 'recall' reports the widest set of candidates."
        ),
    )
    input: PatronusArkEntityOptions = Field(
        default_factory=PatronusArkEntityOptions, description="Labels to act on in the user input."
    )
    output: PatronusArkEntityOptions = Field(
        default_factory=PatronusArkEntityOptions, description="Labels to act on in the bot output."
    )
    retrieval: PatronusArkEntityOptions = Field(
        default_factory=PatronusArkEntityOptions, description="Labels to act on in the retrieved chunks."
    )


class PatronusArkWolfConfig(RailConfigBaseModel):
    """The Wolf Defender prompt-injection model (FP16) that Patronus Ark Core runs locally."""

    model_config = {"extra": "forbid"}

    enabled: bool = Field(default=True, description="Run the Wolf Defender model next to the native injection rules.")
    threshold: float = Field(
        default=0.8, ge=0.0, le=1.0, description="Attack probability at or above which the text is blocked."
    )
    bundle_dir: Optional[str] = Field(
        default=None,
        description=(
            "Directory of the model bundle. Defaults to patronus_ark/wolf under $XDG_CACHE_HOME "
            "(or ~/.cache)/nemoguardrails."
        ),
    )
    download: Literal["missing", "never"] = Field(
        default="missing",
        description=(
            "'missing' lets Patronus Ark Core download the bundle on first use when it is not in bundle_dir; "
            "'never' only loads it."
        ),
    )


class PatronusArkInjectionConfig(RailConfigBaseModel):
    """Prompt-injection detection with Patronus Ark Core."""

    model_config = {"extra": "forbid"}

    native: bool = Field(default=True, description="Run the native, rule-based injection detectors.")
    wolf: PatronusArkWolfConfig = Field(default_factory=PatronusArkWolfConfig, description="The Wolf Defender model.")

    @model_validator(mode="after")
    def _one_detector(self) -> "PatronusArkInjectionConfig":
        if not self.native and not self.wolf.enabled:
            raise ValueError("injection needs the native rules, the Wolf Defender model, or both")
        return self


class PatronusArkShellConfig(RailConfigBaseModel):
    """Shell-command risk verdicts with the Cat model and Cedar policies of Patronus Ark Core."""

    model_config = {"extra": "forbid"}

    ask_action: Literal["block", "allow"] = Field(
        default="block",
        description="What to do with a command whose verdict is 'ask' (risky, but not blocked by a policy).",
    )
    policy_dirs: List[str] = Field(
        default_factory=list, description="Extra directories of Cedar policies, next to the policies of the Cat block."
    )
    allowlist: Dict[str, Literal["ask"]] = Field(
        default_factory=dict,
        description="Policy ids of the Cat block lowered from 'block' to 'ask', for example {'CMD-PIPE-CURL': 'ask'}.",
    )
    block_path: Optional[str] = Field(
        default=None,
        description=(
            "Path of the Cat model block (block.safetensors). Defaults to patronus_ark/cat/block.safetensors "
            "under $XDG_CACHE_HOME (or ~/.cache)/nemoguardrails."
        ),
    )
    download: Literal["missing", "never"] = Field(
        default="missing",
        description="'missing' downloads the block on first use when it is not at block_path; 'never' only loads it.",
    )


class PatronusArkConfig(RailConfigBaseModel):
    """Configuration for the Patronus Ark Core rail."""

    model_config = {"extra": "forbid"}

    rules: Dict[str, bool] = Field(
        default_factory=dict,
        description=(
            "Rule ids switched on (true) or off (false), for example the opt-in bare-format rules. "
            "Rules left out keep the scanner default."
        ),
    )
    pii: PatronusArkPiiConfig = Field(default_factory=PatronusArkPiiConfig, description="PII detection.")
    dlp: PatronusArkDlpConfig = Field(
        default_factory=PatronusArkDlpConfig, description="Secret and data-loss-prevention detection."
    )
    injection: PatronusArkInjectionConfig = Field(
        default_factory=PatronusArkInjectionConfig, description="Prompt-injection detection."
    )
    shell: PatronusArkShellConfig = Field(
        default_factory=PatronusArkShellConfig, description="Shell-command risk verdicts for tool calls."
    )


def build_config_spec() -> RailConfigSpec:
    return RailConfigSpec(
        annotation=Optional[PatronusArkConfig],
        field_info=rail_field(
            default_factory=PatronusArkConfig,
            description="Configuration for the Patronus Ark Core rail.",
        ),
        exports={
            "PatronusArkConfig": PatronusArkConfig,
            "PatronusArkDlpConfig": PatronusArkDlpConfig,
            "PatronusArkEntityOptions": PatronusArkEntityOptions,
            "PatronusArkInjectionConfig": PatronusArkInjectionConfig,
            "PatronusArkPiiConfig": PatronusArkPiiConfig,
            "PatronusArkShellConfig": PatronusArkShellConfig,
            "PatronusArkWolfConfig": PatronusArkWolfConfig,
        },
    )
