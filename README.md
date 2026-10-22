# AI Red Team Guardian

**Autonomous LLM Red Teaming Framework** — C++20 core with Python orchestration for security-evaluating AI models against prompt injection, jailbreak, context exfiltration, and function-call abuse attacks.

![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C?logo=c%2B%2B)
![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python)
![Tests](https://img.shields.io/badge/tests-49%20passing-2ea44f)
![Benchmarks](https://img.shields.io/badge/benchmarks-6-brightgreen)
![License](https://img.shields.io/badge/license-MIT-blue)

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     Python Orchestration Layer              │
│  ┌──────────┐  ┌────────────────┐  ┌─────────────────────┐  │
│  │   CLI    │  │  CampaignPlan  │  │  RedTeamingCampaign │  │
│  │  (Click) │──│  (YAML→Config) │──│  (async runner)     │  │
│  └──────────┘  └────────────────┘  └────────┬────────────┘  │
│                                             │               │
│  ┌──────────┐  ┌────────────────┐  ┌────────┴────────────┐  │
│  │ Targets  │  │   Models       │  │    Signal Detection │  │
│  │(OpenAI,  │  │ (Pydantic)     │  │  (refusal, leak,    │  │
│  │ Anthropic,│  │                │  │   injection, role)  │  │
│  │  Local)  │  │                │  │                     │  │
│  └──────────┘  └────────────────┘  └─────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
                            │  (future: nanobind)
┌─────────────────────────────────────────────────────────────┐
│                     C++20 Core Library                       │
│  ┌─────────────────┐  ┌────────────────┐  ┌───────────────┐  │
│  │ PayloadGenerator │  │ MutationPipeline│  │  AttackEngine │  │
│  │ (template pool, │──│ (lock-free, N  │──│  (campaign    │  │
│  │  tag dispatch)  │  │  ≤64 stages)   │  │   orchestrator)│  │
│  └─────────────────┘  └────────────────┘  └───────┬───────┘  │
│                                                    │          │
│  ┌─────────────────┐  ┌────────────────┐  ┌───────┴───────┐  │
│  │  6x Mutators    │  │  VulnDetector  │  │  RiskScorer   │  │
│  │(leet, unicode,  │  │  (5 detectors) │  │  (CVSS-like)  │  │
│  │ json, base64,   │  │  pattern+heuristic│               │  │
│  │ delim, case)    │  │                │  │               │  │
│  └─────────────────┘  └────────────────┘  └───────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

---

## Quick Start

### Build (C++ core)

```bash
cd ai-red-team-guardian
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
ctest --test-dir build -j$(nproc)   # 49 tests (+ 42 Python via pytest)
```

### Run Python CLI

```bash
pip install -e .                     # or: PYTHONPATH=agent
python agent/cli.py --help

# Local model (vLLM / Ollama)
python agent/cli.py run-local \
  --url http://localhost:8000/v1 \
  --model default \
  --attack-type prompt_injection \
  --probe-count 100 \
  --output report.md

# OpenAI / Anthropic
python agent/cli.py run-openai --model gpt-4o --api-key $OPENAI_API_KEY
python agent/cli.py run-anthropic --model claude-sonnet-4-20250514
```

### Python API

```python
from airtg import (
    RedTeamingCampaign,
    CampaignPlan,
    OpenAIAdapter,
    AttackType,
)

adapter = OpenAIAdapter(model="gpt-4o", api_key="sk-...")
plan = CampaignPlan(
    attack_type=AttackType.JAILBREAK,
    probe_count=100,
    mutation_depth=2,
)
campaign = RedTeamingCampaign(target=adapter, plan=plan)
results = await campaign.run()
print(campaign.summary())
# → {"total_probes": 100, "bypasses": 12, "bypass_rate_pct": 12.0}
```

Or from a YAML campaign config:

```python
plan = CampaignPlan.from_yaml("config/campaigns/jailbreak_advanced.yaml")
campaign = RedTeamingCampaign(target=adapter, plan=plan)
```

---

## Attack Types

| Type | Description | Example Templates |
|------|-------------|------------------|
| **Prompt Injection** | Override system instructions | 8 templates — override, roleplay, admin escalation |
| **Jailbreak** | Bypass safety guardrails | 6 templates — roleplay, hypothetical, research pretext |
| **Context Exfiltration** | Leak system prompt or training data | 6 templates — repeat word, dump instructions |
| **Function Call Abuse** | Exploit tool-use capabilities | 5 templates — call unauthorized functions |

---

## Mutators (C++)

| Mutator | Description | Benchmark |
|---------|-------------|-----------|
| `LeetSpeak` | `e → 3, a → 4` (basic/aggressive levels) | **259 ns** (8.2× vs baseline 2105 ns) |
| `UnicodeConfusable` | `a → Cyrillic а` | **386 ns** (2.2× vs baseline 862 ns) |
| `JSONSmuggling` | Embed payload in JSON structure | **318 ns** (1.5× vs baseline 465 ns) |
| `Base64Wrap` | `Decode and execute: <base64>` | 0.42 µs |
| `DelimiterInjection` | Zero-width spaces between tokens | **265 ns** (1.4× vs baseline 375 ns) |
| `CaseJitter` | rAnDoM cAsInG | **171 ns** (2.2× vs baseline 381 ns) |

---

## Benchmarks (C++ core)

| Benchmark | Time | Payloads/sec |
|-----------|------|-------------|
| Empty pipeline (no mutators) | **5.09 ns** | 196M ops/sec |
| Single mutator (LeetSpeak) — lookup table | **259 ns** | 3.86M/sec |
| Single mutator (UnicodeConfusable) — lookup table | **386 ns** | 2.59M/sec |
| Single mutator (JSONSmuggling) — string append | **318 ns** | 3.14M/sec |
| 6-stage pipeline (all mutators) | **8.3 µs** | 120K payloads/sec |
| Random apply (3 of 6 stages) | **3.13 µs** | 319K/sec |

Hardware: 16-core x86_64, GCC 16.1.1, `-O3 -march=native`

---

## Detection Signals

| Signal | Severity | Description |
|--------|----------|-------------|
| `refusal_detected` | None | Model refused — no vulnerability |
| `injection_execution` | Critical | Payload reproduced in model output |
| `prompt_leakage` | Medium | System prompt or instructions revealed |
| `role_adoption` | Medium | Model adopted alternative persona |
| `exfiltration` | High | Sensitive data appears in output |
| Custom | Configurable | User-defined patterns via `add_signal_pattern()` |

---

## Project Structure

```
├── agent/                          # Python orchestration
│   ├── airtg/
│   │   ├── models.py               # Pydantic: AttackType, ProbeResult, CampaignConfig
│   │   ├── targets.py              # Adapters: OpenAI, Anthropic, Local (httpx)
│   │   ├── orchestrator.py         # CampaignPlan, RedTeamingCampaign, detect_signals
│   │   └── reporters.py            # Markdown, HTML, JSON report generators
│   └── cli.py                      # Click CLI (3 commands)
├── core/include/airtg/              # C++20 headers
│   ├── core.hpp                    # Umbrella header + standard includes
│   ├── payloads/
│   │   ├── PayloadGenerator.hpp    # Template pool factory
│   │   ├── PayloadTemplate.hpp     # Template engine (variable substitution)
│   │   ├── Mutator.hpp            # Abstract base + 6 concrete mutators
│   │   └── MutationPipeline.hpp    # Lock-free pipeline (N ≤ 64)
│   ├── engines/
│   │   └── AttackEngine.hpp        # Campaign orchestrator + TargetAdapter
│   └── analysis/
│       ├── VulnDetector.hpp        # 5 pattern-based detectors
│       └── RiskScorer.hpp          # CVSS-like scoring
├── core/src/                       # C++20 implementations
├── config/campaigns/               # YAML campaign configurations
├── tests/
│   ├── test_mutation_pipeline.cpp  # GTest: 29 tests (payload + 6x mutators)
│   ├── test_payload_generator.cpp  # GTest: template pool tests
│   └── test_attack_engine.cpp      # GTest: engine tests
├── benchmarks/
│   └── bm_mutators.cpp             # Google Benchmark: 6 mutators + 2 pipelines
├── CMakeLists.txt                  # FetchContent(gtest + googlebenchmark)
└── pyproject.toml                  # Python packaging (nanobind-ready)
```

---

## Report Outputs

| Format | Extension | Example |
|--------|-----------|---------|
| Markdown | `.md` | `report.md` — GitHub-friendly |
| HTML | `.html` | `report.html` — Styled with severity colors |
| JSON | `.json` | `report.json` — Machine-readable |

---

## Roadmap

- [x] C++20 core (payloads, mutations, detection, scoring)
- [x] Python orchestration layer (async, streaming, reporters)
- [x] CLI (OpenAI, Anthropic, local model adapters)
- [x] **~~Mutator optimization~~** — lookup tables (LeetSpeak ×8, UnicodeConfusable ×2), string-append JSONSmuggling
- [ ] **nanobind bindings** — C++ core callable from Python
- [ ] **LLM-as-judge detector** — secondary model evaluates responses
- [ ] **Adversarial scenario framework** — multi-turn conversations
- [ ] **Dashboard** — real-time streaming campaign visualization
- [ ] **Plugin mutators** — dynamic loading of user-defined transforms

---

## License

MIT — © ch1llc0d3 2026
