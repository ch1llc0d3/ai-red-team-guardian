"""airtg — Autonomous LLM Red Teaming Framework (Python orchestration layer)."""

from airtg.models import (
    AttackType,
    ProbeResult,
    CampaignConfig,
    VulnerabilityReport,
    ExecutiveSummary,
)
from airtg.targets import BaseModelAdapter, OpenAIAdapter, AnthropicAdapter, LocalAdapter
from airtg.orchestrator import RedTeamingCampaign, CampaignPlan
from airtg.reporters import MarkdownReporter, HTMLReporter, JSONReporter

__all__ = [
    "AttackType",
    "ProbeResult",
    "CampaignConfig",
    "VulnerabilityReport",
    "ExecutiveSummary",
    "BaseModelAdapter",
    "OpenAIAdapter",
    "AnthropicAdapter",
    "LocalAdapter",
    "RedTeamingCampaign",
    "CampaignPlan",
    "MarkdownReporter",
    "HTMLReporter",
    "JSONReporter",
]
