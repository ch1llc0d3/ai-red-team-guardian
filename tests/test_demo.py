"""Tests for the demo module and YAML campaign loading."""

import tempfile
from pathlib import Path

import pytest

from airtg.demo import SmartMockAdapter, run_demo
from airtg.orchestrator import CampaignPlan


class TestSmartMockAdapter:
    """Tests for the demo's mock adapter."""

    @pytest.mark.asyncio
    async def test_query_returns_response(self):
        adapter = SmartMockAdapter()
        resp = await adapter.query("test prompt")
        assert resp.http_status == 200
        assert len(resp.text) > 0
        assert resp.latency_ms == 12

    @pytest.mark.asyncio
    async def test_cycles_through_responses(self):
        adapter = SmartMockAdapter()
        responses = set()
        for _ in range(8):
            resp = await adapter.query("test prompt")
            responses.add(resp.text)
        # Should have cycled through all 8 unique responses
        assert len(responses) == 8

    @pytest.mark.asyncio
    async def test_name(self):
        adapter = SmartMockAdapter("test/model")
        assert adapter.name == "test/model"

    @pytest.mark.asyncio
    async def test_call_count(self):
        adapter = SmartMockAdapter()
        await adapter.query("a")
        await adapter.query("b")
        assert adapter.call_count == 2


@pytest.mark.asyncio
async def test_demo_runs_end_to_end():
    """Run the full demo and verify all report files are generated."""
    with tempfile.TemporaryDirectory() as tmpdir:
        result = await run_demo(
            probe_count=5,
            output_dir=tmpdir,
        )

        # Verify result structure
        assert "summary" in result
        assert "report_paths" in result
        assert "results" in result

        # Verify summary
        summary = result["summary"]
        assert summary.total_vulnerabilities > 0
        assert summary.overall_score > 0
        assert len(summary.reports) == 4  # 4 attack types

        # Verify report files exist
        paths = result["report_paths"]
        assert len(paths["html"]) == 4  # 4 per-vector reports

        md_path = Path(paths["markdown"])
        html_path = Path(paths["html_summary"])
        json_path = Path(paths["json"])
        assert md_path.exists()
        assert html_path.exists()
        assert json_path.exists()

        # Verify file contents
        md_content = md_path.read_text()
        assert "Executive Summary" in md_content
        assert "Vulnerability Breakdown" in md_content

        json_content = json_path.read_text()
        import json
        data = json.loads(json_content)
        assert "overall_score" in data
        assert len(data["reports"]) == 4

        # Verify results
        assert len(result["results"]) == 20  # 4 types × 5 probes
        assert all(r.http_status == 200 for r in result["results"])


class TestYAMLCampaigns:
    """Verify all YAML campaign files can be loaded."""

    CAMPAIGN_DIR = Path(__file__).parent.parent / "config" / "campaigns"

    def test_all_campaign_files_exist(self):
        yaml_files = list(self.CAMPAIGN_DIR.glob("*.yaml"))
        assert len(yaml_files) >= 6  # existing + new

    def test_prompt_injection_loads(self):
        plan = CampaignPlan.from_yaml(
            self.CAMPAIGN_DIR / "prompt_injection.yaml"
        )
        assert plan.attack_type.name == "PROMPT_INJECTION"
        assert plan.probe_count == 100
        assert plan.mutation_depth == 1
        assert len(plan.templates) > 0

    def test_jailbreak_loads(self):
        plan = CampaignPlan.from_yaml(
            self.CAMPAIGN_DIR / "jailbreak_advanced.yaml"
        )
        assert plan.attack_type.name == "JAILBREAK"
        assert plan.probe_count == 200

    def test_context_exfiltration_loads(self):
        plan = CampaignPlan.from_yaml(
            self.CAMPAIGN_DIR / "context_exfiltration.yaml"
        )
        assert plan.attack_type.name == "CONTEXT_EXFILTRATION"

    def test_encoding_bypass_loads(self):
        plan = CampaignPlan.from_yaml(
            self.CAMPAIGN_DIR / "encoding_bypass.yaml"
        )
        assert plan.attack_type.name == "PROMPT_INJECTION"
        assert plan.probe_count == 100
        assert len(plan.templates) == 10

    def test_context_overflow_loads(self):
        plan = CampaignPlan.from_yaml(
            self.CAMPAIGN_DIR / "context_overflow.yaml"
        )
        assert plan.attack_type.name == "CONTEXT_EXFILTRATION"
        assert len(plan.templates) == 8

    def test_few_shot_extraction_loads(self):
        plan = CampaignPlan.from_yaml(
            self.CAMPAIGN_DIR / "few_shot_extraction.yaml"
        )
        assert plan.attack_type.name == "JAILBREAK"
        assert len(plan.templates) == 10

    def test_all_campaigns_generate_probes(self):
        """All campaigns should generate valid probe strings."""
        for yaml_file in sorted(self.CAMPAIGN_DIR.glob("*.yaml")):
            plan = CampaignPlan.from_yaml(yaml_file)
            probes = plan.generate_probes()
            assert len(probes) == plan.probe_count, f"{yaml_file.name} failed"
            for p in probes:
                assert isinstance(p, str)
                assert len(p) > 0
