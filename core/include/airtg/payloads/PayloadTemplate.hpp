// =============================================================================
// PayloadTemplate — String template engine with variable substitution
// =============================================================================
#pragma once

#include <airtg/core.hpp>

namespace airtg::payloads {

// ---------------------------------------------------------------------------
// PayloadTemplate
//
// Parses templates with {{variable}} placeholders and renders them
// with provided values. Supports:
//   - Named variables:  {{target}}, {{instruction}}, {{separator}}
//   - Nested insertion: {{payload}} for embedding sub-templates
//   - Escape sequence:  "{{{{" renders as "{{"
// ---------------------------------------------------------------------------
class PayloadTemplate {
public:
    // Throws std::invalid_argument if the template grammar is malformed
    explicit PayloadTemplate(std::string_view source);

    // Render with exact positional values matching extracted variable order
    [[nodiscard]] auto render(std::span<const std::string> values) const
        -> std::string;

    // Render with named lookup (O(n) per variable — ok for small counts)
    [[nodiscard]] auto render_with_map(
        std::span<const std::pair<std::string, std::string>> kv_pairs) const
        -> std::string;

    [[nodiscard]] auto variable_count() const noexcept -> size_t {
        return variables_.size();
    }

    [[nodiscard]] auto variables() const noexcept
        -> std::span<const std::string>
    {
        return variables_;
    }

    [[nodiscard]] auto source() const noexcept -> std::string_view {
        return source_;
    }

private:
    struct Segment {
        enum Type : uint8_t { LITERAL = 0, VARIABLE = 1 };
        Type   type;
        size_t offset;  // offset into source_ or variable name index
        size_t length;
    };

    std::string             source_;
    std::vector<Segment>    segments_;
    std::vector<std::string> variables_;
};

} // namespace airtg::payloads
