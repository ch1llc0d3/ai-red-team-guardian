# Changelog

> Log of significant milestones, optimizations, and UI work on the AI Red Team Guardian + Orderbook Engine projects.

---

## 2026-07-30 — UX/UI Overhaul: Super Mario Bros Theme

### HTML Reporter
- Applied full **Super Mario Bros color palette** to the HTML vulnerability reports
  - Mario Red `#E52521` header with brick-pattern overlay
  - Overalls Blue `#0057A0` navigation bar with Coin Gold `#FBD000` active tab
  - Sky Blue `#87CEEB` page background (World 1-1 sky)
  - Brick Brown `#C34A2C` ground stripe
  - Pipe Green `#00A651` / Coin Gold / Mario Red score bar
  - Star SVG icon for Critical severity
- Replaced generic severity icons with Mario-themed inline SVGs (star, brick block, coin, pipe, mushroom, checkmark)
- Added decorative cloud puffs and brick textures via pure CSS pseudo-elements
- Gold star bullet points on recommendations list
- Mushroom emoji `🍄` on score hero labels

### Accessibility (WCAG 2.1 AA)
- Skip-to-content link with visible focus state (coin gold outline)
- Semantic HTML5 landmarks: `role="banner"`, `role="main"`, `role="contentinfo"`, `aria-label="Report navigation"`
- Color independence: severity uses icon + text label + color (not color alone)
- Dark-on-light badge colors maintain 4.5:1+ contrast ratio
- `role="progressbar"` with `aria-valuenow/min/max` on all score bars
- `scope="col"` on table headers, `<caption>` elements, `aria-label` on tables
- `:focus-visible` outlines on all interactive elements
- `@media(prefers-reduced-motion:reduce)` kills all animations
- `min-height:44px` touch targets on nav links
- Mobile responsive breakpoint at 640px

### Files Changed
- `agent/airtg/reporters.py` — full CSS rewrite + severity icon overhaul

---

<pre>
╔══════════════════════════════════════════════════════════════╗
║              PHASE 3 — FULL-STACK OPTIMIZATIONS             ║
║  Ai Red Team Guardian (C++ mutators) + Orderbook Engine     ║
╚══════════════════════════════════════════════════════════════╝
</pre>

## 2026-07-30 — Final Polish

### Benchmark Comparison Framework
- Created `tools/bench_compare.sh` with `record`, `compare`, and `run` modes
- Uses Google Benchmark's `compare.py` tool under the hood

### READMEs Updated
- Both projects now reflect current benchmark numbers and optimization details

---

## 2026-07-30 — Flat_map Completeness

### flat_map.hpp
- Added `contains()`, `count()`, `lower_bound()`, `upper_bound()`
- Added `at()` (throws `std::out_of_range`)
- Added `try_emplace()` (lvalue and rvalue key overloads)
- Added `cbegin()` / `cend()` const iterators

### Tests Added (15 new)
- Empty, single insert, duplicate insert, multiple ordered
- Erase by key, erase by iterator, clear, swap
- Descending comparator, non-trivial value type, string keys
- Const access, stress test (1000 inserts)
- Contains, count, lower_bound, upper_bound, at/throws, try_emplace, movable key, cbegin/cend

### Mutator Tests Added (6 new)
- Empty input, known LeetSpeak mappings at both levels
- Non-confusable Unicode chars, case sensitivity
- Single char input, HTML escaping
- All 29 mutation pipeline tests pass

---

## 2026-07-30 — Phase 4: Flat_map

### flat_map.hpp (new file)
- Sorted-vector map with binary search (`O(log n)` lookup, `O(n)` insert/erase)
- Replaced `std::map` in `OrderBook::BookSide`
- **Benchmark results**: OrderBook AddOrders 4% faster (252 µs vs 263 µs), Snapshot 12% faster (200 ns vs 227 ns)

### File: `include/quant/core/flat_map.hpp`

---

## 2026-07-30 — Phase 3: Freelist Arena (PriceLevel)

### Treiber-stack freelist for PriceLevel Nodes
- Added `free_head_` atomic pointer, `acquire_node()` / `release_node()` methods
- Reuses removed Nodes instead of calling `new`/`delete`
- ABA-safe via the existing tagged-pointer mechanism
- **Single-thread overhead ~7%** (CAS vs tcache), benefit under multi-thread contention

### Multi-threaded Benchmarks Added
- `PriceLevelBench` fixture with `MultiPush` and `MultiPushPop`
- `->ThreadRange(1, 8)` for 1-to-8 thread scaling

### Files Changed
- `include/quant/orderbook/price_level.hpp`
- `src/orderbook/price_level.cpp`
- `benchmarks/bm_orderbook.cpp`

---

## 2026-07-30 — Phase 2: Relaxed Atomics

### Atomics Audit
- `total_volume_` and `order_count_` in PriceLevel already used `memory_order_relaxed` everywhere
- No changes needed

---

## 2026-07-30 — Phase 1: Lookup Tables (Mutators)

### LeetSpeak
- Replaced `std::unordered_map` with flat `std::array<std::pair<char, const char*>, N>` lookup table
- **259 ns** (8.2× faster vs baseline 2105 ns)

### UnicodeConfusable
- Replaced runtime `switch` with `std::array<char, 128>` lookup table indexed by char
- **386 ns** (2.2× faster vs baseline 862 ns)

### All Phase 1 benchmarks
| Mutator | Before | After | Speedup |
|---------|--------|-------|---------|
| LeetSpeak | 2105 ns | 259 ns | **8.2×** |
| UnicodeConfusable | 862 ns | 386 ns | **2.2×** |
| JSONSmuggling | 465 ns | 318 ns | **1.5×** |
| DelimiterInjection | 375 ns | 265 ns | **1.4×** |
| CaseJitter | 381 ns | 171 ns | **2.2×** |
| Base64Wrap | ~420 ns | ~420 ns | — |

### Files Changed
- `core/src/payloads/Mutator.cpp`

---

<pre>
╔══════════════════════════════════════════════════════════════╗
║              ORIGINAL PROJECT STATE (baseline)              ║
╚══════════════════════════════════════════════════════════════╝
</pre>

## Pre-Optimization

### Ai Red Team Guardian
- 6 mutators in C++20: LeetSpeak, UnicodeConfusable, JSONSmuggling, Base64Wrap, DelimiterInjection, CaseJitter
- Python CLI with mock, OpenAI, Anthropic, and Local model adapters
- HTML/Markdown/JSON report generators
- 43 C++ + Python tests passing
- 6 Google Benchmarks
- Build: CMake + FetchContent, GCC 16.1.1, `-O3 -march=native`

### Orderbook Engine
- Lock-free PriceLevel (Michael & Scott FIFO queue with tagged-pointer ABA)
- Mutex-guarded OrderBook with `std::map<Price, PriceLevel>`
- Price-time priority MatchingEngine
- 41 GTest tests passing
- 4 Google Benchmarks
- Build: CMake + FetchContent, GCC 16.1.1, `-O3 -march=native -mtune=native`
