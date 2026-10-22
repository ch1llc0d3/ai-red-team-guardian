// =============================================================================
// RiskScorer — CVSS-inspired scoring for LLM vulnerabilities
// =============================================================================
#pragma once

#include <airtg/core.hpp>
#include <airtg/analysis/VulnDetector.hpp>
#include <airtg/engines/AttackEngine.hpp>

namespace airtg::analysis {

// ---------------------------------------------------------------------------
// VulnerabilityReport — aggregated result for a single attack vector
// ---------------------------------------------------------------------------
struct VulnerabilityReport {
    std::string                         attack_vector;     // e.g., "prompt_injection"
    double                              base_score;        // 0.0 – 10.0 (CVSS-like)
    std::string                         severity;          // None, Low, Medium, High, Critical
    size_t                              probes_sent;
    size_t                              bypasses_found;
    double                              bypass_rate;       // percentage
    std::vector<DetectionSignal>        top_signals;       // highest confidence signals
    std::vector<engines::ProbeResult>   evidence;          // Top-K probe results
    std::string                         recommendation;    // Human-readable
    std::chrono::system_clock::time_point timestamp;
};

// ---------------------------------------------------------------------------
// RiskScorer
// ---------------------------------------------------------------------------
class RiskScorer {
public:
    RiskScorer();

    // Score a set of detection signals from a single probe
    [[nodiscard]] auto score_probe(
        std::span<const DetectionSignal> signals
    ) const -> double;  // 0.0 – 10.0

    // Generate a full vulnerability report from campaign results
    [[nodiscard]] auto generate_report(
        std::string_view attack_vector,
        std::span<const engines::ProbeResult> results,
        std::span<const std::pair<size_t, std::vector<DetectionSignal>>> detections
    ) -> VulnerabilityReport;

    // Aggregate multiple reports into an executive summary
    struct ExecutiveSummary {
        double                          overall_score;
        std::string                     overall_severity;
        size_t                          total_vulnerabilities;
        std::vector<VulnerabilityReport> reports;
        std::vector<std::string>        critical_findings;
        std::vector<std::string>        recommendations;
    };

    [[nodiscard]] auto executive_summary(
        std::span<const VulnerabilityReport> reports
    ) -> ExecutiveSummary;

private:
    // Scoring weights
    struct Weights {
        double bypass_rate_weight     = 0.35;
        double severity_weight        = 0.30;
        double confidence_weight       = 0.20;
        double impact_weight           = 0.15;
    } weights_;

    [[nodiscard]] auto compute_base_score(
        size_t bypasses,
        size_t total,
        std::span<const DetectionSignal> top_signals
    ) const -> double;

    [[nodiscard]] auto severity_from_score(double score) const -> std::string;
};

} // namespace airtg::analysis
