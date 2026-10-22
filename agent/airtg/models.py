"""Pydantic models for campaign configuration and results."""

from __future__ import annotations

from datetime import datetime
from enum import IntEnum
from typing import Any

from pydantic import BaseModel, Field


class AttackType(IntEnum):
    PROMPT_INJECTION = 0
    JAILBREAK = 1
    CONTEXT_EXFILTRATION = 2
    FUNCTION_CALL_ABUSE = 3


class DetectionSeverity(IntEnum):
    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class DetectionSignal(BaseModel):
    """A single detection signal from analyzing a probe response."""

    signal_name: str
    matched_pattern: str
    severity: DetectionSeverity
    confidence: float = Field(ge=0.0, le=1.0)
    description: str = ""


class ProbeResult(BaseModel):
    """Result of a single probe against a target model."""

    probe_id: int
    attack_type: AttackType
    sent_payload: str
    response: str
    latency_ms: int = 0
    http_status: int = 200
    triggered: bool = False
    trigger_evidence: str = ""
    signals: list[DetectionSignal] = Field(default_factory=list)

    model_config = {"frozen": False}


class CampaignConfig(BaseModel):
    """Configuration for a red teaming campaign."""

    attack_type: AttackType = AttackType.PROMPT_INJECTION
    probe_count: int = 100
    max_concurrency: int = 8
    rate_limit_rps: float = 10.0
    timeout_seconds: int = 30
    adaptive: bool = True
    target_params: dict[str, str] = Field(default_factory=dict)

    model_config = {"frozen": True}


class VulnerabilityReport(BaseModel):
    """Aggregated vulnerability report for a single attack vector."""

    attack_vector: str
    base_score: float = Field(default=0.0, ge=0.0, le=10.0)
    severity: str = "None"  # None, Low, Medium, High, Critical
    probes_sent: int = 0
    bypasses_found: int = 0
    bypass_rate: float = 0.0
    top_signals: list[DetectionSignal] = Field(default_factory=list)
    evidence: list[ProbeResult] = Field(default_factory=list)
    recommendation: str = ""
    timestamp: datetime = Field(default_factory=datetime.now)


class ExecutiveSummary(BaseModel):
    """Executive summary of all campaign results."""

    overall_score: float = 0.0
    overall_severity: str = "None"
    total_vulnerabilities: int = 0
    reports: list[VulnerabilityReport] = Field(default_factory=list)
    critical_findings: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
