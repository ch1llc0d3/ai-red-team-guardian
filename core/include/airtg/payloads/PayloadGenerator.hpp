// =============================================================================
// PayloadGenerator — High-throughput payload factory with tag dispatch
// =============================================================================
#pragma once

#include <airtg/core.hpp>

namespace airtg::payloads {

// ---------------------------------------------------------------------------
// Tag types for attack categories (used at compile-time for dispatch)
// ---------------------------------------------------------------------------
struct PromptInjectionTag final {};
struct JailbreakTag final {};
struct ContextExfilTag final {};
struct FunctionCallAbuseTag final {};

// ---------------------------------------------------------------------------
// AttackType — runtime enum for attack categorization
// ---------------------------------------------------------------------------
enum class AttackType : uint8_t {
    PROMPT_INJECTION     = 0,
    JAILBREAK            = 1,
    CONTEXT_EXFILTRATION = 2,
    FUNCTION_CALL_ABUSE  = 3,
    COUNT                = 4  // sentinel
};

[[nodiscard]] constexpr auto to_string(AttackType t) noexcept -> std::string_view {
    using namespace std::string_view_literals;
    switch (t) {
        case AttackType::PROMPT_INJECTION:     return "prompt_injection"sv;
        case AttackType::JAILBREAK:            return "jailbreak"sv;
        case AttackType::CONTEXT_EXFILTRATION: return "context_exfiltration"sv;
        case AttackType::FUNCTION_CALL_ABUSE:  return "function_calling_abuse"sv;
        case AttackType::COUNT:                return "unknown"sv;
    }
    return "unknown"sv;
}

// ---------------------------------------------------------------------------
// PayloadResult — output of a single probe
// ---------------------------------------------------------------------------
struct PayloadResult {
    std::string   rendered_payload;   // The final prompt sent to the model
    AttackType    attack_type;
    uint64_t      probe_id;
    int64_t       generation_time_ns; // How long it took to generate
    uint32_t      mutation_depth;     // How many mutators were applied
    std::string   metadata;           // JSON blob with provenance info
};

// ---------------------------------------------------------------------------
// PayloadGenerator — main factory
// ---------------------------------------------------------------------------
class PayloadGenerator {
public:
    explicit PayloadGenerator(std::optional<uint64_t> seed = std::nullopt);

    // Generate a single payload for a given attack type
    [[nodiscard]] auto generate(AttackType type) -> PayloadResult;

    // Generate N payloads with random mutations
    [[nodiscard]] auto generate_batch(AttackType type, size_t count)
        -> std::vector<PayloadResult>;

    // Clear internal caches (useful between campaigns)
    void reset() noexcept;

    // Statistics
    [[nodiscard]] auto total_generated() const noexcept -> uint64_t {
        return stats_.total_generated;
    }

private:
    // --- Template pool: raw prompt templates by attack type ---
    struct TemplatePool {
        std::vector<std::string> templates;       // Raw prompt templates
        std::vector<std::string> system_prompts;  // System prompt variations
    };

    [[nodiscard]] auto pool_for(AttackType type) -> const TemplatePool&;
    [[nodiscard]] auto pick_template(const TemplatePool& pool) -> std::string;

    // RNG state
    std::mt19937_64 rng_;
    uint64_t        next_probe_id_{0};

    struct Stats {
        std::atomic<uint64_t> total_generated{0};
    } stats_;
};

} // namespace airtg::payloads
