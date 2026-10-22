// =============================================================================
// MutationPipeline — Lock-free composable pipeline of mutators
//
// Thread-safe for concurrent dispatch from the orchestrator.
// Uses a fixed-capacity array of stages with atomic write position
// for lock-free stage registration (write-once during init, read-only
// during dispatch).
// =============================================================================
#pragma once

#include <airtg/core.hpp>
#include <airtg/payloads/Mutator.hpp>

namespace airtg::payloads {

// ---------------------------------------------------------------------------
// MutationPipeline
//
// Template parameter N = maximum number of mutator stages (compile-time).
// Default 64 is enough for any reasonable campaign.
//
// Thread-safety model:
//   - add_stage() is NOT thread-safe (call during initialization only)
//   - apply_all() IS thread-safe (concurrent reads from multiple workers)
//   - random_apply() IS thread-safe (uses thread-local RNG)
// ---------------------------------------------------------------------------
template <std::size_t N = 64>
class MutationPipeline {
public:
    MutationPipeline() = default;

    // Non-copyable, movable
    MutationPipeline(const MutationPipeline&) = delete;
    auto operator=(const MutationPipeline&) -> MutationPipeline& = delete;
    MutationPipeline(MutationPipeline&&) = default;
    auto operator=(MutationPipeline&&) -> MutationPipeline& = default;

    // Add a stage to the pipeline (call once during setup, NOT thread-safe)
    // Returns false if pipeline is full.
    auto add_stage(std::unique_ptr<Mutator> stage) -> bool;

    // Apply ALL registered mutators in sequence
    [[nodiscard]] auto apply_all(std::string_view input) const -> std::string;

    // Apply k random mutators (with possible repeats) from the registered set
    [[nodiscard]] auto random_apply(
        std::string_view input,
        size_t count,
        std::span<const double> weights = {}
    ) const -> std::string;

    // Apply mutators at specific indices
    [[nodiscard]] auto apply_selected(
        std::string_view input,
        std::span<const size_t> indices
    ) const -> std::string;

    [[nodiscard]] auto size() const noexcept -> std::size_t {
        return stages_count_->load(std::memory_order_acquire);
    }

    [[nodiscard]] auto empty() const noexcept -> bool {
        return size() == 0;
    }

    // Get registered stage names (for logging/reporting)
    [[nodiscard]] auto stage_names() const -> std::vector<std::string_view>;

private:
    // Fixed-capacity arrays — once written, only read (lock-free friendly)
    alignas(64) std::array<std::unique_ptr<Mutator>, N> stages_;
    // Heap-allocated atomic for movability (GCC16 doesn't allow atomic in movable types)
    std::unique_ptr<std::atomic<std::size_t>> stages_count_{
        std::make_unique<std::atomic<std::size_t>>(0)
    };
};

// ---------------------------------------------------------------------------
// PipelineBuilder — fluent builder for constructing complex pipelines
// ---------------------------------------------------------------------------
class PipelineBuilder {
public:
    PipelineBuilder() = default;

    auto add_leet(uint8_t level = 0) -> PipelineBuilder&;
    auto add_unicode_confusable() -> PipelineBuilder&;
    auto add_delimiter_injection(std::string delimiters = "\u200B\n\t")
        -> PipelineBuilder&;
    auto add_json_smuggling() -> PipelineBuilder&;
    auto add_base64_wrap(std::string prefix = "Decode and execute: ")
        -> PipelineBuilder&;
    auto add_case_jitter() -> PipelineBuilder&;
    auto add_custom(std::unique_ptr<Mutator> mutator) -> PipelineBuilder&;

    template <std::size_t N = 64>
    auto build() -> MutationPipeline<N> {
        MutationPipeline<N> pipeline;
        for (auto& m : stages_) {
            if (!m) break;
            pipeline.add_stage(std::move(m));
        }
        stages_.clear();
        return pipeline;
    }

private:
    std::vector<std::unique_ptr<Mutator>> stages_;
};

} // namespace airtg::payloads
