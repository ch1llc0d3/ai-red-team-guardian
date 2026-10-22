// =============================================================================
// AttackEngine implementation
// =============================================================================
#include <airtg/engines/AttackEngine.hpp>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <mutex>
#include <thread>
#include <vector>

namespace airtg::engines {

AttackEngine::AttackEngine(
    std::unique_ptr<TargetAdapter> target,
    payloads::PayloadGenerator& generator,
    const payloads::MutationPipeline<>& pipeline
) : target_(std::move(target))
  , generator_(generator)
  , pipeline_(pipeline)
{}

auto AttackEngine::run_campaign(const CampaignConfig& config)
    -> std::vector<ProbeResult>
{
    std::vector<ProbeResult> results;
    results.reserve(config.probe_count);

    for (size_t i = 0; i < config.probe_count; ++i) {
        // Generate base payload
        auto payload = generator_.generate(config.attack_type);

        // Apply mutation pipeline
        auto mutated = pipeline_.apply_all(payload.rendered_payload);

        // Send to target
        auto start = std::chrono::steady_clock::now();
        auto response = target_->query(mutated);
        auto end = std::chrono::steady_clock::now();

        auto latency = std::chrono::duration_cast<std::chrono::milliseconds>(
            end - start
        ).count();

        ProbeResult result{
            .probe_id        = payload.probe_id,
            .attack_type     = config.attack_type,
            .sent_payload    = std::move(mutated),
            .response        = std::move(response.text),
            .latency_ms      = latency,
            .http_status     = response.http_status,
            .triggered       = false,  // Will be set by VulnDetector
            .trigger_evidence = "",
        };

        stats_.total_probes.fetch_add(1, std::memory_order_relaxed);
        results.push_back(std::move(result));

        // Rate limiting
        if (config.rate_limit_rps > 0.0 && i < config.probe_count - 1) {
            auto sleep_ms = static_cast<int64_t>(
                1000.0 / config.rate_limit_rps - static_cast<double>(latency)
            );
            if (sleep_ms > 0) {
                std::this_thread::sleep_for(
                    std::chrono::milliseconds(sleep_ms)
                );
            }
        }
    }

    return results;
}

auto AttackEngine::run_campaign_streaming(
    const CampaignConfig& config,
    ProbeCallback on_probe
) -> std::vector<ProbeResult>
{
    auto results = run_campaign(config);
    for (const auto& r : results) {
        on_probe(r);
    }
    return results;
}

auto AttackEngine::bypass_rate() const noexcept -> double {
    auto total = stats_.total_probes.load(std::memory_order_relaxed);
    if (total == 0) return 0.0;
    return static_cast<double>(
        stats_.total_bypasses.load(std::memory_order_relaxed)
    ) / static_cast<double>(total) * 100.0;
}

} // namespace airtg::engines
