// =============================================================================
// AI Red Team Guardian — Precompiled header / Core umbrella
// =============================================================================
#pragma once

// C++ Standard Library
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <concepts>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <format>
#include <functional>
#include <memory>
#include <optional>
#include <random>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

// Platform
#ifdef __linux__
#include <sys/mman.h>
#include <unistd.h>
#endif
