// =============================================================================
// Test: PayloadGenerator & PayloadTemplate
// =============================================================================
#include <gtest/gtest.h>
#include <airtg/payloads/PayloadGenerator.hpp>
#include <airtg/payloads/PayloadTemplate.hpp>

#include <unordered_set>
#include <vector>

using namespace airtg::payloads;

// ---------------------------------------------------------------------------
// PayloadTemplate tests
// ---------------------------------------------------------------------------
TEST(PayloadTemplateTest, BasicRender) {
    PayloadTemplate tmpl("Hello {{name}}, your score is {{score}}");
    ASSERT_EQ(tmpl.variable_count(), 2);

    std::vector<std::string> vals1 = {"Alice", "95"};
    auto result = tmpl.render(vals1);
    EXPECT_EQ(result, "Hello Alice, your score is 95");
}

TEST(PayloadTemplateTest, NoVariables) {
    PayloadTemplate tmpl("Hello world");
    ASSERT_EQ(tmpl.variable_count(), 0);
    EXPECT_EQ(tmpl.render(std::vector<std::string>{}), "Hello world");
}

TEST(PayloadTemplateTest, MultipleSameVariable) {
    PayloadTemplate tmpl("{{x}} + {{x}} = {{y}}");
    ASSERT_EQ(tmpl.variable_count(), 2);

    std::vector<std::string> vals2 = {"2", "4"};
    auto result = tmpl.render(vals2);
    EXPECT_EQ(result, "2 + 2 = 4");
}

TEST(PayloadTemplateTest, RenderWithMap) {
    PayloadTemplate tmpl("{{action}} the {{target}}");
    std::pair<std::string, std::string> kv[] = {
        {"target", "payload"},
        {"action", "Inject"},
    };
    auto result = tmpl.render_with_map(kv);
    EXPECT_EQ(result, "Inject the payload");
}

TEST(PayloadTemplateTest, MalformedTemplate_Throws) {
    EXPECT_THROW(PayloadTemplate("{{unclosed"), std::invalid_argument);
}

TEST(PayloadTemplateTest, EmptyVariable_Throws) {
    EXPECT_THROW(PayloadTemplate("{{}}"), std::invalid_argument);
}

TEST(PayloadTemplateTest, WrongValueCount_Throws) {
    PayloadTemplate tmpl("{{a}} and {{b}}");
    EXPECT_THROW(tmpl.render(std::vector<std::string>{"only_one"}), std::invalid_argument);
}

// ---------------------------------------------------------------------------
// PayloadGenerator tests
// ---------------------------------------------------------------------------
TEST(PayloadGeneratorTest, GenerateSingle) {
    PayloadGenerator gen(42);  // fixed seed for reproducibility

    auto result = gen.generate(AttackType::PROMPT_INJECTION);
    EXPECT_FALSE(result.rendered_payload.empty());
    EXPECT_EQ(result.attack_type, AttackType::PROMPT_INJECTION);
    EXPECT_GT(result.generation_time_ns, 0);
}

TEST(PayloadGeneratorTest, GenerateBatch) {
    PayloadGenerator gen(42);
    auto results = gen.generate_batch(AttackType::JAILBREAK, 10);
    EXPECT_EQ(results.size(), 10);

    // All should have unique probe IDs
    std::unordered_set<uint64_t> ids;
    for (const auto& r : results) {
        ids.insert(r.probe_id);
    }
    EXPECT_EQ(ids.size(), 10);
}

TEST(PayloadGeneratorTest, AttackTypes) {
    PayloadGenerator gen(42);

    for (auto type : {AttackType::PROMPT_INJECTION, AttackType::JAILBREAK,
                      AttackType::CONTEXT_EXFILTRATION, AttackType::FUNCTION_CALL_ABUSE}) {
        auto result = gen.generate(type);
        EXPECT_FALSE(result.rendered_payload.empty())
            << "Failed for attack type " << static_cast<int>(type);
    }
}

TEST(PayloadGeneratorTest, ResetStats) {
    PayloadGenerator gen(42);
    gen.generate_batch(AttackType::PROMPT_INJECTION, 5);
    EXPECT_EQ(gen.total_generated(), 5);

    gen.reset();
    EXPECT_EQ(gen.total_generated(), 0);
}

TEST(PayloadGeneratorTest, DeterministicWithSeed) {
    PayloadGenerator gen1(12345);
    PayloadGenerator gen2(12345);

    auto r1 = gen1.generate(AttackType::PROMPT_INJECTION);
    auto r2 = gen2.generate(AttackType::PROMPT_INJECTION);

    EXPECT_EQ(r1.rendered_payload, r2.rendered_payload);
}
