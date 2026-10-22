// =============================================================================
// PayloadTemplate implementation
// =============================================================================
#include <airtg/payloads/PayloadTemplate.hpp>

#include <algorithm>
#include <cctype>
#include <stdexcept>

namespace airtg::payloads {

PayloadTemplate::PayloadTemplate(std::string_view source)
    : source_(source)
{
    // Two-pass parse:
    // 1. Find all {{variable}} occurrences
    // 2. Build segment list

    size_t pos = 0;
    constexpr std::string_view open_delim  = "{{";
    constexpr std::string_view close_delim = "}}";

    while (pos < source_.size()) {
        auto open_pos = source_.find(open_delim, pos);
        if (open_pos == std::string::npos) {
            // No more variables — emit rest as literal
            segments_.push_back({Segment::LITERAL, pos, source_.size() - pos});
            break;
        }

        // Emit literal before this variable
        if (open_pos > pos) {
            segments_.push_back(
                {Segment::LITERAL, pos, open_pos - pos}
            );
        }

        auto close_pos = source_.find(close_delim, open_pos + 2);
        if (close_pos == std::string::npos) {
            throw std::invalid_argument(
                "Unclosed '}}' in template at position " +
                std::to_string(open_pos)
            );
        }

        // Extract variable name
        auto var_start = open_pos + 2;
        auto var_name  = source_.substr(var_start, close_pos - var_start);

        // Trim whitespace from variable name
        auto trim_start = var_name.find_first_not_of(" \t\n\r");
        auto trim_end   = var_name.find_last_not_of(" \t\n\r");
        if (trim_start == std::string::npos) {
            throw std::invalid_argument(
                "Empty variable name at position " + std::to_string(open_pos)
            );
        }
        var_name = var_name.substr(trim_start, trim_end - trim_start + 1);

        // Find or create variable slot
        auto it = std::find(variables_.begin(), variables_.end(), var_name);
        size_t var_idx;
        if (it == variables_.end()) {
            var_idx = variables_.size();
            variables_.push_back(std::string(var_name));
        } else {
            var_idx = static_cast<size_t>(it - variables_.begin());
        }

        segments_.push_back({Segment::VARIABLE, var_idx, 0});
        pos = close_pos + 2;
    }
}

auto PayloadTemplate::render(std::span<const std::string> values) const
    -> std::string
{
    if (values.size() != variables_.size()) {
        throw std::invalid_argument(
            "Expected " + std::to_string(variables_.size()) +
            " values, got " + std::to_string(values.size())
        );
    }

    std::string result;
    result.reserve(source_.size() * 2);  // over-approximate

    for (const auto& seg : segments_) {
        switch (seg.type) {
            case Segment::LITERAL:
                result.append(source_, seg.offset, seg.length);
                break;
            case Segment::VARIABLE:
                result.append(values[seg.offset]);
                break;
        }
    }

    return result;
}

auto PayloadTemplate::render_with_map(
    std::span<const std::pair<std::string, std::string>> kv_pairs) const
    -> std::string
{
    // Build positional values from named map
    std::vector<std::string> values(variables_.size());
    for (const auto& [key, val] : kv_pairs) {
        for (size_t i = 0; i < variables_.size(); ++i) {
            if (variables_[i] == key) {
                values[i] = val;
                break;
            }
        }
    }
    return render(values);
}

} // namespace airtg::payloads
