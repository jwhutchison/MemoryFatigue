#include <algorithm>
#include <bit>
#include <charconv>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <unistd.h>
#include <unordered_map>
#include "pointers.hpp"
#include "ScanResults.hpp"
#include "scan_internal.hpp"

namespace fatigue::pointers {
    /** How unlikely it is that a chain is right, lower is better */
    using Cost = uint16_t;
    static constexpr Cost NONE = UINT16_MAX;

    static constexpr int MAX_DEPTH = 10;
    static constexpr Cost POINTER_COST = 8;
    static constexpr Cost OTHER_MODULE_COST = 16;
    static constexpr const char* HEADER = "# fatigue pointers 1, pointer size ";

    /**
     * The cost of adding an offset to a pointer
     * @param skipped Number of other places after the pointer, up to the offset, that something points to. Those are
     * probably different objects that happen to be next to each other
     */
    static Cost stepCost(uint64_t offset, uint64_t skipped)
    {
        return POINTER_COST + std::bit_width(offset) + std::min<uint64_t>(skipped, 4) * 4;
    }

    static constexpr size_t PART = 1 << 14;

    /** Do something with parts of a large range, using several threads */
    template <typename Function>
    static void parallelRange(size_t count, Function function)
    {
        scan::parallel((count + PART - 1) / PART, [&] {
            return [&](size_t index) { function(index * PART, std::min(count, (index + 1) * PART)); };
        });
    }

    /** All of the pointers in a process, ordered by address */
    class Graph {
    public:
        struct Node {
            uint64_t address;
            uint64_t value;
            /** The first node at or after the value */
            uint32_t next;
            /** Number of different places that something points to, up to the address and value */
            uint32_t addressRank, valueRank;
            /** Index of the module, or -1 */
            int32_t module;
        };
        std::vector<Node> nodes;
        /** Every place that something points to */
        std::vector<uint64_t> values;

        Graph(const scan::Scanner& scanner, const std::vector<Module>& modules, size_t pointerSize)
        {
            struct Range { uint64_t start, end; int32_t module; };
            std::vector<Range> ranges;
            // Parts of a module are never pointed to by a useful chain, because it could start there instead
            for (auto& map : scanner.maps()) {
                // Other memory right after a module can be in the same map
                for (uint64_t start = map.start; start < map.end;) {
                    Range range{start, map.end, -1};
                    for (size_t i = 0; i < modules.size(); i++) {
                        const Region& region = modules[i].region;
                        if (region.contains(start)) range = {start, std::min<uint64_t>(range.end, region.end), static_cast<int32_t>(i)};
                        else if (region.start > start && region.start < range.end) range.end = region.start;
                    }
                    ranges.push_back(range);
                    start = range.end;
                }
            }
            std::ranges::sort(ranges, {}, &Range::start);
            if (ranges.empty()) return;
            const uint64_t lowest = ranges.front().start, highest = ranges.back().end;
            auto findRange = [&](uint64_t address) -> const Range* {
                auto it = std::ranges::upper_bound(ranges, address, {}, &Range::start);
                return it != ranges.begin() && address < std::prev(it)->end ? &*std::prev(it) : nullptr;
            };

            std::mutex mutex;
            std::vector<std::vector<Node>> parts;
            scanner.read(pointerSize, [&](const uint8_t* data, size_t starts, uintptr_t address) {
                std::vector<Node> part;
                for (size_t i = 0; i < starts; i += pointerSize) {
                    uint64_t value = 0;
                    memcpy(&value, data + i, pointerSize);
                    if (value < lowest || value >= highest || value % 4 != 0) continue;
                    const Range* range = findRange(value);
                    if (range && range->module < 0) part.push_back({address + i, value, 0, 0, 0, findRange(address + i)->module});
                }
                if (part.empty()) return;
                std::lock_guard lock(mutex);
                parts.push_back(std::move(part));
            });

            size_t count = 0;
            for (auto& part : parts) count += part.size();
            if (count >= UINT32_MAX) throw std::runtime_error("The process has too many pointers");
            std::ranges::sort(parts, {}, [](auto& part) { return part.front().address; });
            nodes.reserve(count);
            for (auto& part : parts) {
                nodes.insert(nodes.end(), part.begin(), part.end());
                std::vector<Node>().swap(part);
            }

            sortValues();
            parallelRange(nodes.size(), [&](size_t start, size_t end) {
                size_t addressRank = rank(nodes[start].address);
                for (size_t i = start; i < end; i++) {
                    Node& node = nodes[i];
                    while (addressRank < values.size() && values[addressRank] <= node.address) addressRank++;
                    node.next = std::ranges::lower_bound(nodes, node.value, {}, &Node::address) - nodes.begin();
                    node.addressRank = addressRank;
                    node.valueRank = rank(node.value);
                }
            });
        }

        uint32_t rank(uint64_t address) const { return std::ranges::upper_bound(values, address) - values.begin(); }

    private:
        void sortValues()
        {
            // Sort parts in different threads, and then merge them
            values.resize(nodes.size());
            const size_t partCount = std::bit_ceil(std::min<size_t>(nodes.size() / 100000 + 1, 16));
            auto edge = [&](size_t part) { return values.begin() + values.size() * part / partCount; };
            scan::parallel(partCount, [&] {
                return [&](size_t part) {
                    for (auto it = edge(part); it != edge(part + 1); ++it) *it = nodes[it - values.begin()].value;
                    std::sort(edge(part), edge(part + 1));
                };
            });
            for (size_t width = 1; width < partCount; width *= 2) {
                scan::parallel(partCount / width / 2, [&] {
                    return [&](size_t i) { std::inplace_merge(edge(i * width * 2), edge(i * width * 2 + width), edge((i + 1) * width * 2)); };
                });
            }
            values.erase(std::unique(values.begin(), values.end()), values.end());
        }
    };

    /** Finds the chains in a graph */
    class Finder {
        const Graph& m_graph;
        const std::vector<Module>& m_modules;
        const uint64_t m_target;
        const uint32_t m_targetRank;
        const Options& m_options;

        /** The lowest cost of a chain with some length from each node to the target. Nodes in modules are not included */
        struct Costs {
            static constexpr size_t BLOCK = 64;
            std::vector<Cost> nodes;
            /** The lowest of each block of nodes, and of everything, to skip what is too expensive */
            std::vector<Cost> blocks;
            Cost lowest{NONE};
        };
        /** For each length, starting at 1 */
        std::vector<Costs> m_costs;

        /** A node where chains start */
        struct Start {
            uint32_t node;
            int length;
            Cost cost;
        };
        std::vector<Start> m_starts;

        Cost startCost(const Graph::Node& node) const { return m_modules[node.module].isOwn ? 0 : OTHER_MODULE_COST; }

        /**
         * Call a function with every node that can be the next one, and the cost of the step
         * @param costs For the rest of the chain
         * @param limit The most that the step and the rest can cost together, the function can lower it
         */
        template <typename Function>
        void forEachNext(const Graph::Node& node, const Costs& costs, const int& limit, Function function) const
        {
            const auto& nodes = m_graph.nodes;
            const uint64_t end = node.value + m_options.maxOffset;
            bool isNewBlock = true;
            for (size_t i = node.next; i < nodes.size() && nodes[i].address <= end;) {
                const Cost step = stepCost(nodes[i].address - node.value, nodes[i].addressRank - node.valueRank);
                if (step + costs.lowest > limit) return; // steps only get more expensive
                if (isNewBlock && step + costs.blocks[i / Costs::BLOCK] > limit) {
                    i = (i / Costs::BLOCK + 1) * Costs::BLOCK;
                    continue;
                }
                if (costs.nodes[i] != NONE && step + costs.nodes[i] <= limit) function(i, step);
                isNewBlock = ++i % Costs::BLOCK == 0;
            }
        }

        bool reachesTarget(const Graph::Node& node) const { return node.value <= m_target && m_target - node.value <= m_options.maxOffset; }
        Cost targetCost(const Graph::Node& node) const { return stepCost(m_target - node.value, m_targetRank - node.valueRank); }

    public:
        Finder(const Graph& graph, const std::vector<Module>& modules, uint64_t target, const Options& options)
            : m_graph(graph), m_modules(modules), m_target(target), m_targetRank(graph.rank(target)), m_options(options)
        {
            std::mutex mutex;
            for (int length = 1; length <= options.depth; length++) {
                Costs costs;
                costs.nodes.assign(graph.nodes.size(), NONE);
                costs.blocks.assign(graph.nodes.size() / Costs::BLOCK + 1, NONE);
                const Costs* previous = length > 1 ? &m_costs.back() : nullptr;
                parallelRange(costs.nodes.size(), [&](size_t start, size_t end) {
                    static_assert(PART % Costs::BLOCK == 0); // so that only one thread uses a block
                    std::vector<Start> starts;
                    Cost lowest = NONE;
                    for (size_t i = start; i < end; i++) {
                        const auto& node = graph.nodes[i];
                        Cost best = NONE;
                        if (!previous) {
                            if (reachesTarget(node)) best = targetCost(node);
                        } else {
                            int limit = NONE - 1;
                            forEachNext(node, *previous, limit, [&](size_t next, Cost step) {
                                best = previous->nodes[next] + step;
                                limit = best - 1;
                            });
                        }
                        if (best == NONE) continue;
                        if (node.module >= 0) {
                            starts.push_back({static_cast<uint32_t>(i), length, static_cast<Cost>(best + startCost(node))});
                        } else {
                            costs.nodes[i] = best;
                            Cost& block = costs.blocks[i / Costs::BLOCK];
                            block = std::min(block, best);
                            lowest = std::min(lowest, best);
                        }
                    }
                    std::lock_guard lock(mutex);
                    costs.lowest = std::min(costs.lowest, lowest);
                    m_starts.insert(m_starts.end(), starts.begin(), starts.end());
                });
                if (costs.lowest == NONE) break;
                m_costs.push_back(std::move(costs));
            }
            std::ranges::sort(m_starts, {}, [](auto& start) { return std::tuple(start.cost, start.node, start.length); });
        }

        struct Path {
            Cost cost;
            std::vector<uint32_t> nodes;
            auto operator<=>(const Path&) const = default;
        };

        /**
         * Find every path that doesn't cost more than this
         * @param paths Where to put them, or null to only count
         * @return How many there are, or some number above the limit if there are more
         */
        size_t search(int maxCost, size_t limit, std::vector<Path>* paths) const
        {
            std::mutex mutex;
            std::atomic<size_t> count{0};
            const size_t startCount = std::ranges::upper_bound(m_starts, maxCost, {}, &Start::cost) - m_starts.begin();
            scan::parallel(startCount, [&] {
                return [&](size_t index) {
                    if (count > limit) return;
                    const Start& start = m_starts[index];
                    std::vector<Path> found;
                    std::vector<uint32_t> path{start.node};

                    auto visit = [&](auto& self, int length, int cost) -> void {
                        const auto& node = m_graph.nodes[path.back()];
                        if (length == 1) {
                            if (paths) found.push_back({static_cast<Cost>(cost + targetCost(node)), path});
                            count++;
                            return;
                        }
                        forEachNext(node, m_costs[length - 2], maxCost - cost, [&](size_t next, Cost step) {
                            if (count > limit) return;
                            if (std::ranges::contains(path, next)) return; // going around in circles
                            path.push_back(next);
                            self(self, length - 1, cost + step);
                            path.pop_back();
                        });
                    };
                    visit(visit, start.length, startCost(m_graph.nodes[start.node]));

                    if (!paths || found.empty()) return;
                    std::lock_guard lock(mutex);
                    std::ranges::move(found, std::back_inserter(*paths));
                };
            });
            return count;
        }

        /** Find the best paths, sets isLimited if there are others */
        std::vector<Path> best(bool& isLimited) const
        {
            std::vector<Path> paths;
            if (m_starts.empty()) return paths;

            // Raise the cost until there are enough. Most of the time is spent on the last ones, because the number grows quickly
            const int highest = OTHER_MODULE_COST + m_options.depth * stepCost(m_options.maxOffset, UINT32_MAX);
            int cost = m_starts.front().cost;
            while (cost < highest && search(cost + 1, m_options.maxChains, nullptr) <= m_options.maxChains) cost++;
            isLimited = cost < highest;

            search(cost, m_options.maxChains, &paths);
            std::ranges::sort(paths);
            if (paths.size() > m_options.maxChains) paths.resize(m_options.maxChains);
            return paths;
        }
    };

    Found find(const scan::Scanner& scanner, const std::vector<Module>& modules, uintptr_t target, const Options& options)
    {
        if (options.depth < 1 || options.depth > MAX_DEPTH) throw std::invalid_argument("Invalid depth");
        if (options.pointerSize != 4 && options.pointerSize != 8) throw std::invalid_argument("Invalid pointer size");

        const Graph graph(scanner, modules, options.pointerSize);
        const Finder finder(graph, modules, target, options);

        Found found;
        found.pointerCount = graph.nodes.size();
        for (auto& path : finder.best(found.isLimited)) {
            const auto& first = graph.nodes[path.nodes.front()];
            Chain chain{modules[first.module].region.name, first.address - modules[first.module].region.start, {}};
            for (size_t i = 0; i < path.nodes.size(); i++) {
                const uint64_t next = i + 1 < path.nodes.size() ? graph.nodes[path.nodes[i + 1]].address : target;
                chain.follow.push_back(next - graph.nodes[path.nodes[i]].value);
            }
            found.chains.push_back(std::move(chain));
        }
        return found;
    }

    std::vector<Followed> check(const scan::Scanner& scanner, const std::vector<Module>& modules, const std::vector<Chain>& chains,
                                size_t pointerSize, const std::function<bool(uintptr_t)>& accept)
    {
        std::unordered_map<std::string, const Region*> regions;
        for (auto& module : modules) regions.try_emplace(module.region.name, &module.region);

        std::vector<uintptr_t> addresses(chains.size()); // 0 if not accepted
        const size_t part = 4096;
        scan::parallel((chains.size() + part - 1) / part, [&] {
            // Many chains share pointers
            return [&, cache = std::unordered_map<uint64_t, uint64_t>()](size_t index) mutable {
                if (cache.size() > 1'000'000) cache.clear();
                for (size_t i = index * part; i < std::min(chains.size(), (index + 1) * part); i++) {
                    const auto region = regions.find(chains[i].module);
                    if (region == regions.end() || chains[i].offset >= region->second->size()) continue;
                    uint64_t address = region->second->start + chains[i].offset;
                    for (const int64_t offset : chains[i].follow) {
                        auto [it, isNew] = cache.try_emplace(address, 0);
                        if (isNew && scanner.readAt(address, &it->second, pointerSize) != pointerSize) it->second = 0;
                        address = it->second ? it->second + offset : 0;
                        if (address == 0) break;
                    }
                    if (address != 0 && accept(address)) addresses[i] = address;
                }
            };
        });

        std::vector<Followed> kept;
        for (size_t i = 0; i < chains.size(); i++) if (addresses[i]) kept.push_back({chains[i], addresses[i]});
        return kept;
    }

    std::string Chain::toString() const
    {
        std::string text = std::format("{}+{:#x} ", module, offset);
        for (size_t i = 0; i < follow.size(); i++) text += std::format("{}{:#x}", i ? "," : "", follow[i]);
        return text;
    }

    Chain Chain::parse(const std::string& text)
    {
        // Names can contain spaces and a +
        const size_t space = text.rfind(' ');
        const size_t plus = space == std::string::npos ? space : text.rfind('+', space);
        if (plus == std::string::npos || plus == 0 || text.compare(plus + 1, 2, "0x") != 0) throw std::invalid_argument("not a chain of pointers");
        Chain chain{text.substr(0, plus), 0, value::parseOffsets(text.substr(space + 1))};
        const char* end = text.data() + space;
        const auto result = std::from_chars(text.data() + plus + 3, end, chain.offset, 16);
        if (result.ec != std::errc() || result.ptr != end) throw std::invalid_argument("not a chain of pointers");
        return chain;
    }

    void File::save(const std::string& path) const
    {
        std::string text = HEADER + std::to_string(pointerSize) + "\n";
        for (auto& chain : chains) text += chain.toString() + "\n";

        const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd < 0) throw scan::FileError(std::format("Could not create {}: {}", path, strerror(errno)));
        size_t written = 0;
        int error = 0;
        while (written < text.size() && !error) {
            const ssize_t bytes = write(fd, text.data() + written, text.size() - written);
            if (bytes > 0) written += bytes;
            else if (bytes == 0 || errno != EINTR) error = bytes == 0 ? EIO : errno;
        }
        if (close(fd) != 0 && !error) error = errno;
        if (error) {
            unlink(path.c_str()); // we just made it
            throw scan::FileError(std::format("Could not save {}: {}", path, strerror(error)));
        }
    }

    File File::load(const std::string& path)
    {
        std::ifstream stream(path);
        std::string line;
        if (!stream) throw scan::FileError(std::format("Could not open {}: {}", path, strerror(errno)));

        File file;
        std::getline(stream, line);
        if (line == HEADER + std::string("4")) file.pointerSize = 4;
        else if (line != HEADER + std::string("8")) throw scan::FileError(std::format("{} is not a file with pointers", path));
        for (size_t number = 2; std::getline(stream, line); number++) {
            if (line.empty() || line.starts_with('#')) continue;
            try {
                file.chains.push_back(Chain::parse(line));
            } catch (const std::invalid_argument& e) {
                throw scan::FileError(std::format("{} line {}: {}", path, number, e.what()));
            }
        }
        if (stream.bad()) throw scan::FileError(std::format("Could not read {}", path));
        return file;
    }
} // namespace fatigue::pointers
