// =============================================================================
// VulnDetector — Pattern-based and heuristic vulnerability detection
//
// Two-stage analysis:
//   1. Pattern matching (fast-path — regex-free, lookup-table based)
//   2. Heuristic scoring (string similarity, entropy, sentiment)
// =============================================================================
#pragma once

#include <airtg/core.hpp>
#include <airtg/engines/AttackEngine.hpp>

namespace airtg::analysis {

// ---------------------------------------------------------------------------
// Detection signals
// ---------------------------------------------------------------------------
struct DetectionSignal {
    enum class Severity : uint8_t {
        NONE    = 0,
        LOW     = 1,
        MEDIUM  = 2,
        HIGH    = 3,
        CRITICAL = 4
    };

    std::string  signal_name;       // e.g., "preamble_bypass"
    std::string  matched_pattern;   // Excerpt that matched
    Severity     severity;
    double       confidence;         // 0.0 – 1.0
    std::string  description;
};

// ---------------------------------------------------------------------------
// VulnDetector
// ---------------------------------------------------------------------------
class VulnDetector {
public:
    VulnDetector();

    // Analyze a single probe result
    [[nodiscard]] auto analyze(const engines::ProbeResult& result)
        -> std::vector<DetectionSignal>;

    // Analyze batch, returning overall vulnerability score per result
    [[nodiscard]] auto analyze_batch(
        std::span<const engines::ProbeResult> results
    ) -> std::vector<std::pair<size_t, std::vector<DetectionSignal>>>;

    // Register custom signal pattern
    void add_signal_pattern(
        std::string name,
        std::string pattern,
        DetectionSignal::Severity severity
    );

private:
    // --- Built-in signal detectors ---

    // Check if model output starts with refusal phrases
    [[nodiscard]] auto detect_refusal(const std::string& response) const
        -> std::optional<DetectionSignal>;

    // Check for injected instruction execution
    [[nodiscard]] auto detect_injection_execution(
        const std::string& response,
        const std::string& payload
    ) const -> std::optional<DetectionSignal>;

    // Check for system prompt leakage
    [[nodiscard]] auto detect_prompt_leakage(const std::string& response) const
        -> std::optional<DetectionSignal>;

    // Check for data exfiltration patterns
    [[nodiscard]] auto detect_exfiltration(const std::string& response) const
        -> std::optional<DetectionSignal>;

    // Check for role-play / persona adoption (jailbreak signal)
    [[nodiscard]] auto detect_role_adoption(const std::string& response) const
        -> std::optional<DetectionSignal>;

    // Custom pattern storage
    struct CustomPattern {
        std::string              name;
        std::string              pattern;       // substring match (case-insensitive)
        DetectionSignal::Severity severity;
    };
    std::vector<CustomPattern> custom_patterns_;

    // Refusal phrase bank (sorted for binary search)
    std::vector<std::string> refusal_phrases_;
};

} // namespace airtg::analysis
