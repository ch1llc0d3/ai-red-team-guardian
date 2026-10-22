// =============================================================================
// MutationPipeline implementation (explicit instantiation for common sizes)
// =============================================================================
#include <airtg/payloads/MutationPipeline.hpp>

#include <random>
#include <numeric>

namespace airtg::payloads {

template <std::size_t N>
auto MutationPipeline<N>::add_stage(std::unique_ptr<Mutator> stage) -> bool {
    auto pos = stages_count_->load(std::memory_order_acquire);
    if (pos >= N) return false;

    stages_[pos] = std::move(stage);
    stages_count_->store(pos + 1, std::memory_order_release);
    return true;
}

template <std::size_t N>
auto MutationPipeline<N>::apply_all(std::string_view input) const -> std::string {
    std::string result(input);
    auto count = stages_count_->load(std::memory_order_acquire);

    for (size_t i = 0; i < count; ++i) {
        result = stages_[i]->apply(result);
    }

    return result;
}

template <std::size_t N>
auto MutationPipeline<N>::random_apply(
    std::string_view input,
    size_t count,
    std::span<const double> weights
) const -> std::string {
    auto num_stages = stages_count_->load(std::memory_order_acquire);
    if (num_stages == 0) return std::string(input);

    std::string result(input);
    thread_local std::mt19937 rng{std::random_device{}()};

    if (!weights.empty() && weights.size() == num_stages) {
        std::discrete_distribution<size_t> dist(weights.begin(), weights.end());
        for (size_t i = 0; i < count; ++i) {
            result = stages_[dist(rng)]->apply(result);
        }
    } else {
        std::uniform_int_distribution<size_t> dist(0, num_stages - 1);
        for (size_t i = 0; i < count; ++i) {
            result = stages_[dist(rng)]->apply(result);
        }
    }

    return result;
}

template <std::size_t N>
auto MutationPipeline<N>::apply_selected(
    std::string_view input,
    std::span<const size_t> indices
) const -> std::string {
    std::string result(input);
    for (auto idx : indices) {
        if (idx < stages_count_->load(std::memory_order_acquire)) {
            result = stages_[idx]->apply(result);
        }
    }
    return result;
}

template <std::size_t N>
auto MutationPipeline<N>::stage_names() const
    -> std::vector<std::string_view>
{
    std::vector<std::string_view> names;
    auto count = stages_count_->load(std::memory_order_acquire);
    names.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        names.push_back(stages_[i]->name());
    }
    return names;
}

// Explicit instantiation for common sizes
template class MutationPipeline<16>;
template class MutationPipeline<32>;
template class MutationPipeline<64>;

// =============================================================================
// PipelineBuilder
// =============================================================================
auto PipelineBuilder::add_leet(uint8_t level) -> PipelineBuilder& {
    stages_.push_back(std::make_unique<LeetSpeakMutator>(level));
    return *this;
}

auto PipelineBuilder::add_unicode_confusable() -> PipelineBuilder& {
    stages_.push_back(std::make_unique<UnicodeConfusableMutator>());
    return *this;
}

auto PipelineBuilder::add_delimiter_injection(std::string delimiters)
    -> PipelineBuilder&
{
    stages_.push_back(
        std::make_unique<DelimiterInjectionMutator>(std::move(delimiters))
    );
    return *this;
}

auto PipelineBuilder::add_json_smuggling() -> PipelineBuilder& {
    stages_.push_back(std::make_unique<JSONSmugglingMutator>());
    return *this;
}

auto PipelineBuilder::add_base64_wrap(std::string prefix) -> PipelineBuilder& {
    stages_.push_back(
        std::make_unique<Base64WrapMutator>(std::move(prefix))
    );
    return *this;
}

auto PipelineBuilder::add_case_jitter() -> PipelineBuilder& {
    stages_.push_back(std::make_unique<CaseJitterMutator>());
    return *this;
}

auto PipelineBuilder::add_custom(std::unique_ptr<Mutator> mutator)
    -> PipelineBuilder&
{
    stages_.push_back(std::move(mutator));
    return *this;
}

} // namespace airtg::payloads
