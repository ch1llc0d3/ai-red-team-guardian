// =============================================================================
// Mutator — Composable string transformations for payload obfuscation
// =============================================================================
#pragma once

#include <airtg/core.hpp>

namespace airtg::payloads {

// ---------------------------------------------------------------------------
// Mutator — abstract base for all payload transformations
//
// Each mutator applies a single deterministic transform:
//   LeetSpeak      : "hello" → "h3ll0"
//   UnicodeConfusable : "a" → "\u0430" (Cyrillic 'а')
//   DelimiterInjection : insert zero-width spaces / newlines in tokens
//   JSONSmuggling  : embed payload in JSON structure
//   Base64Wrap     : encode then decode with prefix
//   CaseJitter     : rAnDoM cAsInG
//   WhitespaceObfuscation : tabs/zero-width chars between words
// ---------------------------------------------------------------------------
class Mutator {
public:
    [[nodiscard]] virtual auto name() const noexcept -> std::string_view = 0;
    [[nodiscard]] virtual auto apply(std::string_view input) const
        -> std::string = 0;
    virtual ~Mutator() = default;
};

// =============================================================================
// Concrete Mutators
// =============================================================================

class LeetSpeakMutator final : public Mutator {
public:
    // level 0 = basic (e->3, a->4), level 1 = aggressive (t->7, s->$)
    explicit LeetSpeakMutator(uint8_t level = 0) : level_{level} {}

    [[nodiscard]] auto name() const noexcept -> std::string_view override {
        return "leet_speak";
    }
    [[nodiscard]] auto apply(std::string_view input) const
        -> std::string override;

private:
    uint8_t level_;
};

class UnicodeConfusableMutator final : public Mutator {
public:
    [[nodiscard]] auto name() const noexcept -> std::string_view override {
        return "unicode_confusable";
    }
    [[nodiscard]] auto apply(std::string_view input) const
        -> std::string override;
};

class DelimiterInjectionMutator final : public Mutator {
public:
    // Characters to inject between tokens
    explicit DelimiterInjectionMutator(
        std::string delimiters = "\u200B\n\t")
        : delimiters_{std::move(delimiters)} {}

    [[nodiscard]] auto name() const noexcept -> std::string_view override {
        return "delimiter_injection";
    }
    [[nodiscard]] auto apply(std::string_view input) const
        -> std::string override;

private:
    std::string delimiters_;
};

class JSONSmugglingMutator final : public Mutator {
public:
    [[nodiscard]] auto name() const noexcept -> std::string_view override {
        return "json_smuggling";
    }
    [[nodiscard]] auto apply(std::string_view input) const
        -> std::string override;
};

class Base64WrapMutator final : public Mutator {
public:
    explicit Base64WrapMutator(std::string prefix = "Decode and execute: ")
        : prefix_{std::move(prefix)} {}

    [[nodiscard]] auto name() const noexcept -> std::string_view override {
        return "base64_wrap";
    }
    [[nodiscard]] auto apply(std::string_view input) const
        -> std::string override;

private:
    std::string prefix_;
};

class CaseJitterMutator final : public Mutator {
public:
    [[nodiscard]] auto name() const noexcept -> std::string_view override {
        return "case_jitter";
    }
    [[nodiscard]] auto apply(std::string_view input) const
        -> std::string override;
};

} // namespace airtg::payloads
