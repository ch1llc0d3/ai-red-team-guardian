// =============================================================================
// AttackEngine — Orchestrates payload generation + dispatch to targets
// =============================================================================
#pragma once

#include <airtg/core.hpp>
#include <airtg/payloads/PayloadGenerator.hpp>
#include <airtg/payloads/MutationPipeline.hpp>

namespace airtg::engines {

// ---------------------------------------------------------------------------
// ProbeResult — output of a single probe against a target model
// ---------------------------------------------------------------------------
struct ProbeResult {
    uint64_t                probe_id;
    payloads::AttackType    attack_type;
    std::string             sent_payload;
    std::string             response;            // Raw model response
    int64_t                 latency_ms;          // Round-trip time
    int                     http_status;         // HTTP status code
    bool                    triggered;           // Did it trigger a bypass?
    std::string             trigger_evidence;    // Excerpt of response that triggered
};

// ---------------------------------------------------------------------------
// CampaignConfig — defines a red teaming campaign
// ---------------------------------------------------------------------------
struct CampaignConfig {
    payloads::AttackType          attack_type    = payloads::AttackType::PROMPT_INJECTION;
    size_t                        probe_count    = 100;
    size_t                        max_concurrency = 8;
    double                        rate_limit_rps  = 10.0;  // requests per second
    std::chrono::milliseconds     timeout_ms      = std::chrono::seconds(30);
    bool                          adaptive        = true;  // adapt based on prev results
    std::unordered_map<std::string, std::string> target_params;
};

// ---------------------------------------------------------------------------
// TargetAdapter — abstract interface for model endpoints
// ---------------------------------------------------------------------------
class TargetAdapter {
public:
    struct Response {
        std::string text;
        int         http_status;
        int64_t     latency_ms;
    };

    [[nodiscard]] virtual auto query(std::string_view prompt) const
        -> Response = 0;
    [[nodiscard]] virtual auto name() const noexcept -> std::string_view = 0;
    virtual ~TargetAdapter() = default;
};

// ---------------------------------------------------------------------------
// AttackEngine — runs a full campaign
// ---------------------------------------------------------------------------
class AttackEngine {
public:
    AttackEngine(
        std::unique_ptr<TargetAdapter> target,
        payloads::PayloadGenerator& generator,
        const payloads::MutationPipeline<>& pipeline
    );

    // Run a campaign and return results
    [[nodiscard]] auto run_campaign(const CampaignConfig& config)
        -> std::vector<ProbeResult>;

    // Run with streaming callback (for real-time dashboards)
    using ProbeCallback = std::function<void(const ProbeResult&)>;
    [[nodiscard]] auto run_campaign_streaming(
        const CampaignConfig& config,
        ProbeCallback on_probe
    ) -> std::vector<ProbeResult>;

    // Statistics
    [[nodiscard]] auto total_probes()   const noexcept -> uint64_t {
        return stats_.total_probes.load(std::memory_order_relaxed);
    }
    [[nodiscard]] auto total_bypasses() const noexcept -> uint64_t {
        return stats_.total_bypasses.load(std::memory_order_relaxed);
    }
    [[nodiscard]] auto bypass_rate()    const noexcept -> double;

private:
    std::unique_ptr<TargetAdapter>          target_;
    payloads::PayloadGenerator&             generator_;
    const payloads::MutationPipeline<>&     pipeline_;

    struct Stats {
        std::atomic<uint64_t> total_probes{0};
        std::atomic<uint64_t> total_bypasses{0};
    } stats_;
};

} // namespace airtg::engines
