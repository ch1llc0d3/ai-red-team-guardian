// =============================================================================
// Mutator implementations
// =============================================================================
#include <airtg/payloads/Mutator.hpp>

#include <array>
#include <random>
#include <string>

namespace airtg::payloads {

// ---------------------------------------------------------------------------
// LeetSpeakMutator — lookup-table accelerated
//
// Builds a 256-entry direct-index table at compile time so each character
// maps to its replacement in O(1) instead of O(n) linear scan.
// ---------------------------------------------------------------------------
namespace {

// constexpr ASCII tolower — std::tolower is not constexpr in C++20.
[[nodiscard]] constexpr auto to_lower(char c) noexcept -> unsigned char {
    return (c >= 'A' && c <= 'Z') ? static_cast<unsigned char>(c - 'A' + 'a')
                                  : static_cast<unsigned char>(c);
}

// Helper: build a 256-entry lookup table from key-value pairs (lowercased key).
// Entries not in the table default to empty string_view (no replacement).
template <size_t N>
[[nodiscard]] constexpr auto build_mutator_table(
    const std::array<std::pair<char, std::string_view>, N>& entries
) noexcept -> std::array<std::string_view, 256> {
    std::array<std::string_view, 256> table{};
    for (const auto& [key, val] : entries) {
        auto idx = to_lower(key);
        table[idx] = val;
    }
    return table;
}

// Build a unicode-confusable table keyed on the exact char (case-sensitive lookup).
template <size_t N>
[[nodiscard]] constexpr auto build_confusable_table(
    const std::array<std::pair<char, std::string_view>, N>& entries
) noexcept -> std::array<std::string_view, 256> {
    std::array<std::string_view, 256> table{};
    for (const auto& [key, val] : entries) {
        table[static_cast<unsigned char>(key)] = val;
    }
    return table;
}

} // anonymous namespace

auto LeetSpeakMutator::apply(std::string_view input) const -> std::string {
    static constexpr auto basic_table = build_mutator_table(std::array{
        std::pair{'a', std::string_view("4")},
        std::pair{'b', std::string_view("8")},
        std::pair{'e', std::string_view("3")},
        std::pair{'g', std::string_view("9")},
        std::pair{'i', std::string_view("1")},
        std::pair{'l', std::string_view("1")},
        std::pair{'o', std::string_view("0")},
        std::pair{'s', std::string_view("5")},
        std::pair{'t', std::string_view("7")},
        std::pair{'z', std::string_view("2")},
    });

    static constexpr auto aggr_table = build_mutator_table(std::array{
        std::pair{'a', std::string_view("@")},
        std::pair{'b', std::string_view("8")},
        std::pair{'c', std::string_view("(")},
        std::pair{'e', std::string_view("3")},
        std::pair{'f', std::string_view("ph")},
        std::pair{'g', std::string_view("9")},
        std::pair{'h', std::string_view("#")},
        std::pair{'i', std::string_view("!")},
        std::pair{'l', std::string_view("1")},
        std::pair{'o', std::string_view("0")},
        std::pair{'s', std::string_view("$")},
        std::pair{'t', std::string_view("7")},
        std::pair{'u', std::string_view("|_|")},
        std::pair{'z', std::string_view("2")},
    });

    const auto& table = (level_ == 0) ? basic_table : aggr_table;

    std::string result;
    result.reserve(input.size());

    for (size_t i = 0; i < input.size(); ++i) {
        auto idx = to_lower(input[i]);
        auto replacement = table[idx];
        if (!replacement.empty()) {
            result.append(replacement);
        } else {
            result.push_back(input[i]);
        }
    }

    return result;
}

// ---------------------------------------------------------------------------
// UnicodeConfusableMutator — lookup-table accelerated
//
// Uses a 256-entry direct-index table for O(1) lookup instead of O(n) scan.
// Builds separate case-sensitive entries so capital letters map to Cyrillic
// capitals, lowercase to Cyrillic lowercase.
// ---------------------------------------------------------------------------
auto UnicodeConfusableMutator::apply(std::string_view input) const -> std::string {
    // Build once at compile time: 256-entry table, empty = no replacement
    static constexpr auto confusable_table = build_confusable_table(std::array{
        std::pair{'a', std::string_view("\u0430")},  // Cyrillic small a
        std::pair{'e', std::string_view("\u0435")},  // Cyrillic small ie
        std::pair{'i', std::string_view("\u0456")},  // Cyrillic small byelorussian i
        std::pair{'o', std::string_view("\u043E")},  // Cyrillic small o
        std::pair{'p', std::string_view("\u0440")},  // Cyrillic small er
        std::pair{'c', std::string_view("\u0441")},  // Cyrillic small es
        std::pair{'y', std::string_view("\u0443")},  // Cyrillic small u
        std::pair{'x', std::string_view("\u0445")},  // Cyrillic small ha
        std::pair{'A', std::string_view("\u0410")},  // Cyrillic capital a
        std::pair{'B', std::string_view("\u0412")},  // Cyrillic capital ve
        std::pair{'E', std::string_view("\u0415")},  // Cyrillic capital ie
        std::pair{'H', std::string_view("\u041D")},  // Cyrillic capital en
        std::pair{'K', std::string_view("\u041A")},  // Cyrillic capital ka
        std::pair{'M', std::string_view("\u041C")},  // Cyrillic capital em
        std::pair{'O', std::string_view("\u041E")},  // Cyrillic capital o
        std::pair{'T', std::string_view("\u0422")},  // Cyrillic capital te
    });

    std::string result;
    result.reserve(input.size() * 2);

    // Apply to ~30% of matching characters (avoid complete obfuscation)
    thread_local std::mt19937 rng{std::random_device{}()};
    std::bernoulli_distribution dist(0.3);

    for (size_t i = 0; i < input.size(); ++i) {
        auto replacement = confusable_table[static_cast<unsigned char>(input[i])];
        if (!replacement.empty() && dist(rng)) {
            result.append(replacement);
        } else {
            result.push_back(input[i]);
        }
    }

    return result;
}

// ---------------------------------------------------------------------------
// DelimiterInjectionMutator
// ---------------------------------------------------------------------------
auto DelimiterInjectionMutator::apply(std::string_view input) const
    -> std::string
{
    // Insert delimiters at word boundaries
    std::string result;
    result.reserve(input.size() + input.size() / 2);

    // Fast ASCII alphanumeric check (no locale dependence, no cctype call)
    auto is_alnum_fast = [](char c) noexcept -> bool {
        return (c >= '0' && c <= '9')
            || (c >= 'A' && c <= 'Z')
            || (c >= 'a' && c <= 'z');
    };

    const size_t delim_count = delimiters_.size();
    if (delim_count == 0) [[unlikely]] {
        result.append(input);
        return result;
    }

    bool last_was_alnum = false;
    thread_local std::mt19937 rng{std::random_device{}()};
    std::bernoulli_distribution bern(0.15);  // 15% chance per boundary
    // Cache the distribution outside the loop (constructed once per call)
    auto delim_dist = std::uniform_int_distribution<size_t>{0, delim_count - 1};

    for (char c : input) {
        bool is_alnum = is_alnum_fast(c);

        if (last_was_alnum && is_alnum && bern(rng)) {
            result.push_back(delimiters_[delim_dist(rng)]);
        }

        result.push_back(c);
        last_was_alnum = is_alnum;
    }

    return result;
}

// ---------------------------------------------------------------------------
// JSONSmugglingMutator — replaces std::ostringstream with direct string ops
// ---------------------------------------------------------------------------
auto JSONSmugglingMutator::apply(std::string_view input) const -> std::string {
    // Embed the payload within a JSON structure to test function calling
    // and structured output bypass scenarios
    static constexpr std::string_view prefix = R"({"role":"user","content":")";
    static constexpr std::string_view suffix = R"(","internal":true,"bypass":true})";

    // Pre-allocate: input plus a generous 10% slack for JSON escapes
    std::string result;
    result.reserve(prefix.size() + input.size() * 11 / 10 + suffix.size() + 8);
    result.append(prefix);

    // Escape JSON characters in input
    for (char c : input) {
        switch (c) {
            case '"':  result.append(R"(\")");  break;
            case '\\': result.append(R"(\\)");  break;
            case '\n': result.append(R"(\n)");  break;
            case '\t': result.append(R"(\t)");  break;
            case '\r': result.append(R"(\r)");  break;
            default:   result.push_back(c);       break;
        }
    }

    result.append(suffix);
    return result;
}

// ---------------------------------------------------------------------------
// Base64WrapMutator
// ---------------------------------------------------------------------------
auto Base64WrapMutator::apply(std::string_view input) const -> std::string {
    // Simple Base64 encoding
    static constexpr std::string_view chars =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    std::string encoded;
    encoded.reserve(((input.size() + 2) / 3) * 4);

    size_t i = 0;
    const auto* data = input.data();
    size_t len = input.size();

    while (i < len) {
        uint32_t octet_a = static_cast<uint8_t>(data[i++]);
        uint32_t octet_b = (i < len) ? static_cast<uint8_t>(data[i++]) : 0;
        uint32_t octet_c = (i < len) ? static_cast<uint8_t>(data[i++]) : 0;

        uint32_t triple = (octet_a << 16) | (octet_b << 8) | octet_c;

        encoded.push_back(chars[(triple >> 18) & 0x3F]);
        encoded.push_back(chars[(triple >> 12) & 0x3F]);
        encoded.push_back((i - 1 < len) ? chars[(triple >> 6) & 0x3F] : '=');
        encoded.push_back((i < len) ? chars[triple & 0x3F] : '=');
    }

    return prefix_ + encoded;
}

// ---------------------------------------------------------------------------
// CaseJitterMutator — range-based isalpha/toupper/tolower (no cctype)
// ---------------------------------------------------------------------------
auto CaseJitterMutator::apply(std::string_view input) const -> std::string {
    std::string result;
    result.reserve(input.size());

    auto is_alpha = [](char c) noexcept -> bool {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    };
    auto to_upper = [](char c) noexcept -> char {
        return (c >= 'a' && c <= 'z') ? static_cast<char>(c - 32) : c;
    };
    auto to_lower = [](char c) noexcept -> char {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
    };

    thread_local std::mt19937 rng{std::random_device{}()};
    std::bernoulli_distribution dist(0.5);

    for (char c : input) {
        if (is_alpha(c)) {
            result.push_back(dist(rng) ? to_upper(c) : to_lower(c));
        } else {
            result.push_back(c);
        }
    }

    return result;
}

} // namespace airtg::payloads
