#include <algorithm>
#include <cstring>
#include <fcntl.h>
#include <format>
#include <stdexcept>
#include <sys/file.h>
#include <sys/stat.h>
#include <utility>
#include <unistd.h>
#include "ScanResults.hpp"
#include "scan_internal.hpp"

namespace fatigue::scan {
    static const char MAGIC[8] = {'M', 'F', 'S', 'C', 'A', 'N', '0', '1'};
    /** Matches are saved in units of this size, even if real pages are larger */
    static constexpr size_t PAGE = 4096;

    /**
     * A page with at least one match. If there are few, it is followed by their offsets and values.
     * If there are many, it is followed by a bit for every possible match, and all of the page
     */
    struct PageHeader {
        uint64_t address;
        uint16_t count;
        uint16_t isFull;
        uint32_t unused;
    };

    static size_t bitmapSize(size_t align) { return (PAGE / align + 7) / 8; }
    static size_t fewSize(size_t count, size_t size) { return count * (sizeof(uint16_t) + size); }
    static size_t fullSize(size_t size, size_t align) { return bitmapSize(align) + PAGE + size - 1; }

    /** Add a page to a batch. Data has to contain all of the values */
    static void appendPage(std::vector<uint8_t>& out, uint64_t address, const std::vector<uint16_t>& offsets,
                           const uint8_t* data, size_t available, size_t size, size_t align)
    {
        if (offsets.empty()) return;
        const bool isFull = fewSize(offsets.size(), size) > fullSize(size, align);
        const PageHeader header{address, static_cast<uint16_t>(offsets.size()), isFull, 0};
        size_t at = out.size();
        out.resize(at + sizeof(header) + (isFull ? fullSize(size, align) : fewSize(offsets.size(), size)));
        memcpy(&out[at], &header, sizeof(header));
        at += sizeof(header);
        if (isFull) {
            for (const uint16_t offset : offsets) out[at + offset / align / 8] |= 1 << (offset / align % 8);
            memcpy(&out[at + bitmapSize(align)], data, std::min(available, PAGE + size - 1));
        } else {
            memcpy(&out[at], offsets.data(), offsets.size() * sizeof(uint16_t));
            at += offsets.size() * sizeof(uint16_t);
            for (const uint16_t offset : offsets) {
                memcpy(&out[at], data + offset, size);
                at += size;
            }
        }
    }

    /** Call page for every page in a batch, with a function that calls another one for every match */
    template <typename Page>
    static void readPages(const std::vector<uint8_t>& batch, size_t size, size_t align, Page page)
    {
        auto check = [](bool ok) { if (!ok) throw FileError("The results file is damaged"); };
        for (size_t at = 0; at < batch.size();) {
            PageHeader header;
            check(batch.size() - at >= sizeof(header));
            memcpy(&header, &batch[at], sizeof(header));
            at += sizeof(header);
            const size_t length = header.isFull ? fullSize(size, align) : fewSize(header.count, size);
            check(batch.size() - at >= length && header.count > 0 && header.count <= PAGE && header.address % PAGE == 0);
            const uint8_t* data = &batch[at];
            at += length;

            const bool goOn = page(header.address, [&](auto match) {
                if (header.isFull) {
                    const uint8_t* values = data + bitmapSize(align);
                    for (size_t i = 0; i < PAGE / align; i++) if (data[i / 8] >> (i % 8) & 1) match(i * align, values + i * align);
                } else {
                    const uint8_t* values = data + header.count * sizeof(uint16_t);
                    for (size_t i = 0; i < header.count; i++) {
                        uint16_t offset;
                        memcpy(&offset, data + i * sizeof(offset), sizeof(offset));
                        check(offset < PAGE);
                        match(offset, values + i * size);
                    }
                }
            });
            if (!goOn) return;
        }
    }

    /** Writes a step. If it isn't finished, the file stays as it was */
    class ScanResults::Writer {
        ScanResults& m_results;
        std::atomic<uint64_t> m_end;
        std::atomic<uint64_t> m_count{0};
        std::mutex m_mutex;
        std::vector<Batch> m_batches;
        bool m_done{false};
    public:
        explicit Writer(ScanResults& results) : m_results(results), m_end(results.m_header.end) {}
        ~Writer()
        {
            if (!m_done && ftruncate(m_results.m_file, m_results.m_header.end) != 0) {} // it is ignored anyway
        }

        /** Can be used by several threads */
        void add(uint64_t address, const std::vector<uint8_t>& data, uint64_t count)
        {
            if (data.empty()) return;
            const uint64_t position = m_end.fetch_add(data.size());
            m_results.writeAt(position, data.data(), data.size());
            m_count += count;
            std::lock_guard lock(m_mutex);
            m_batches.push_back({address, position, data.size()});
        }

        uint64_t finish()
        {
            if (m_count == 0) return 0;
            std::sort(m_batches.begin(), m_batches.end(), [](auto& a, auto& b) { return a.address < b.address; });

            Header header = m_results.m_header;
            const Step step{header.step, header.end, m_count, m_batches.size()};
            header.step = m_end;
            header.end = header.step + sizeof(step) + m_batches.size() * sizeof(Batch);
            header.steps++;
            m_results.writeAt(header.step, &step, sizeof(step));
            m_results.writeAt(header.step + sizeof(step), m_batches.data(), m_batches.size() * sizeof(Batch));
            m_results.writeAt(0, &header, sizeof(header)); // now it counts

            m_results.m_header = header;
            m_results.m_step = step;
            m_results.m_batches = std::move(m_batches);
            m_done = true;
            return m_count;
        }
    };

    ScanResults::ScanResults(ScanResults&& other) noexcept
        : m_path(std::move(other.m_path)), m_file(std::exchange(other.m_file, -1)), m_header(other.m_header),
          m_step(other.m_step), m_batches(std::move(other.m_batches)) {}

    ScanResults::~ScanResults()
    {
        if (m_file < 0) return;
        if (m_header.steps == 0) unlink(m_path.c_str());
        close(m_file);
    }

    ScanResults ScanResults::create(const std::string& path, pid_t pid, const Query& query)
    {
        if (query.size() == 0 || query.size() > MAX_SIZE) throw FileError(std::format("Only values of up to {} bytes can be saved", MAX_SIZE));

        ScanResults results;
        results.m_path = path;
        // Only readable by the owner, because it contains memory from another process; never overwrites a file
        results.m_file = ::open(path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (results.m_file < 0) throw FileError(std::format("Could not create {}: {}", path, strerror(errno)));
        flock(results.m_file, LOCK_EX | LOCK_NB);

        Header& header = results.m_header;
        memcpy(header.magic, MAGIC, sizeof(MAGIC));
        header.pid = pid;
        header.type = query.type ? static_cast<int32_t>(*query.type) : -1;
        header.startTime = proc::getStartTime(pid);
        proc::getBootId().copy(header.bootId, sizeof(header.bootId) - 1);
        header.size = query.size();
        header.align = query.align;
        header.end = sizeof(header);
        results.writeAt(0, &header, sizeof(header));
        return results;
    }

    ScanResults ScanResults::open(const std::string& path)
    {
        ScanResults results;
        results.m_path = path;
        results.m_header.steps = 1; // never delete a file that we didn't create
        results.m_file = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
        if (results.m_file < 0) throw FileError(std::format("Could not open {}: {}", path, strerror(errno)));
        if (flock(results.m_file, LOCK_EX | LOCK_NB) != 0) throw FileError(std::format("{} is being used", path));

        struct stat info{};
        Header header{};
        const bool isRead = fstat(results.m_file, &info) == 0 && pread64(results.m_file, &header, sizeof(header), 0) == sizeof(header);
        if (!isRead || memcmp(header.magic, MAGIC, sizeof(MAGIC)) != 0) throw FileError(std::format("{} is not a results file", path));

        const bool isNumber = header.type >= 0 && header.type <= static_cast<int32_t>(value::Type::Double);
        const bool isValid = header.steps > 0 && header.end <= static_cast<uint64_t>(info.st_size)
            && header.size > 0 && header.size <= MAX_SIZE
            && (header.type == -1 || (isNumber && value::sizeOf(static_cast<value::Type>(header.type)) == header.size))
            && header.align > 0 && header.align <= PAGE && PAGE % header.align == 0;
        if (!isValid) throw FileError("The results file is damaged");
        header.bootId[sizeof(header.bootId) - 1] = '\0';
        results.m_header = header;
        results.loadStep();
        return results;
    }

    void ScanResults::readAt(uint64_t position, void* data, size_t length) const
    {
        if (position > m_header.end || length > m_header.end - position) throw FileError("The results file is damaged");
        for (size_t done = 0; done < length;) {
            const ssize_t bytes = pread64(m_file, static_cast<uint8_t*>(data) + done, length - done, position + done);
            if (bytes < 0 && errno == EINTR) continue;
            if (bytes <= 0) throw FileError(std::format("Could not read {}: {}", m_path, bytes ? strerror(errno) : "it is too short"));
            done += bytes;
        }
    }

    void ScanResults::writeAt(uint64_t position, const void* data, size_t length)
    {
        for (size_t done = 0; done < length;) {
            const ssize_t bytes = pwrite64(m_file, static_cast<const uint8_t*>(data) + done, length - done, position + done);
            if (bytes < 0 && errno == EINTR) continue;
            if (bytes <= 0) throw FileError(std::format("Could not write {}: {}", m_path, strerror(errno)));
            done += bytes;
        }
    }

    void ScanResults::loadStep()
    {
        readAt(m_header.step, &m_step, sizeof(m_step));
        if (m_step.batches > m_header.end / sizeof(Batch)) throw FileError("The results file is damaged");
        m_batches.resize(m_step.batches);
        readAt(m_header.step + sizeof(m_step), m_batches.data(), m_batches.size() * sizeof(Batch));
    }

    std::vector<uint8_t> ScanResults::loadBatch(const Batch& batch) const
    {
        const size_t most = CHUNK_SIZE / PAGE * (sizeof(PageHeader) + fullSize(size(), align()));
        if (batch.length > most) throw FileError("The results file is damaged");
        std::vector<uint8_t> data(batch.length);
        readAt(batch.position, data.data(), data.size());
        return data;
    }

    bool ScanResults::isProcessRunning() const
    {
        return proc::getBootId() == m_header.bootId && proc::getStartTime(m_header.pid) == m_header.startTime;
    }

    std::optional<value::Type> ScanResults::type() const
    {
        if (m_header.type < 0) return std::nullopt;
        return static_cast<value::Type>(m_header.type);
    }

    Condition ScanResults::parseCondition(std::string_view text) const
    {
        Condition condition;
        if (text == "changed") return condition;
        if (text == "unchanged") { condition.kind = Condition::Kind::Unchanged; return condition; }
        if (text == "increased" || text == "decreased") {
            if (!type()) throw std::invalid_argument("only numbers can be increased or decreased");
            condition.kind = text == "increased" ? Condition::Kind::Increased : Condition::Kind::Decreased;
            return condition;
        }

        condition.kind = Condition::Kind::Matches;
        const bool addType = type() && text.find(':') == std::string_view::npos;
        condition.query = Query::parse(addType ? std::string(value::typeName(*type())) + ":" + std::string(text) : std::string(text));
        if (condition.query.any || condition.query.type != type()) throw std::invalid_argument("must have the same type as the first scan");
        if (condition.query.size() != size()) throw std::invalid_argument(std::format("must have the same length as the first scan ({} bytes)", size()));
        return condition;
    }

    uint64_t ScanResults::scan(const Scanner& scanner, const Query& query, const std::vector<uintptr_t>* addresses)
    {
        Writer writer(*this);
        scanner.read(size(), [&](const uint8_t* data, size_t starts, uintptr_t address) {
            std::vector<uint8_t> batch;
            std::vector<uint16_t> offsets;
            size_t page = 0;
            uint64_t count = 0;
            auto finishPage = [&] {
                appendPage(batch, address + page, offsets, data + page, starts + size() - 1 - page, size(), align());
                count += offsets.size();
                offsets.clear();
            };
            auto add = [&](size_t i) {
                if (i - page >= PAGE) {
                    finishPage();
                    page = i / PAGE * PAGE;
                }
                offsets.push_back(i - page);
            };
            if (addresses) {
                for (auto it = std::lower_bound(addresses->begin(), addresses->end(), address); it != addresses->end() && *it < address + starts; ++it) add(*it - address);
            } else {
                findMatches(data, starts, query, add);
            }
            finishPage();
            writer.add(address, batch, count);
        });
        return writer.finish();
    }

    /** Get a function that decides whether to keep a match, for numbers */
    template <typename T, typename Use>
    static void withNumberTest(const Condition& condition, Use use)
    {
        auto load = [](const uint8_t* data) { T number; memcpy(&number, data, sizeof(T)); return number; };
        switch (condition.kind) {
            case Condition::Kind::Increased: return use([=](const uint8_t* before, const uint8_t* now) { return load(now) > load(before); });
            case Condition::Kind::Decreased: return use([=](const uint8_t* before, const uint8_t* now) { return load(now) < load(before); });
            case Condition::Kind::Changed: return use([](const uint8_t* before, const uint8_t* now) { return memcmp(before, now, sizeof(T)) != 0; });
            case Condition::Kind::Unchanged: return use([](const uint8_t* before, const uint8_t* now) { return memcmp(before, now, sizeof(T)) == 0; });
            case Condition::Kind::Matches: {
                const T min = load(condition.query.min.data()), max = load(condition.query.max.data());
                return use([=](const uint8_t*, const uint8_t* now) { return load(now) >= min && load(now) <= max; });
            }
            case Condition::Kind::Addresses: return;
        }
    }

    uint64_t ScanResults::next(const Scanner& scanner, const Condition& condition)
    {
        const size_t size = this->size();

        /** Go through all matches. Test gets the address, and the value before and now */
        auto run = [&](auto test) {
            Writer writer(*this);
            parallel(m_batches.size(), [&] {
                return [&, now = std::vector<uint8_t>(PAGE + size - 1), offsets = std::vector<uint16_t>()](size_t i) mutable {
                    const std::vector<uint8_t> before = loadBatch(m_batches[i]);
                    std::vector<uint8_t> batch;
                    uint64_t count = 0;
                    readPages(before, size, align(), [&](uint64_t address, auto forEachMatch) {
                        const size_t available = scanner.readAt(address, now.data(), now.size());
                        offsets.clear();
                        forEachMatch([&](size_t offset, const uint8_t* value) {
                            if (offset + size <= available && test(address + offset, value, &now[offset])) offsets.push_back(offset);
                        });
                        appendPage(batch, address, offsets, now.data(), available, size, align());
                        count += offsets.size();
                        return true;
                    });
                    writer.add(m_batches[i].address, batch, count);
                };
            });
            return writer.finish();
        };

        if (condition.kind == Condition::Kind::Addresses) {
            return run([&](uintptr_t address, const uint8_t*, const uint8_t*) {
                return std::binary_search(condition.addresses.begin(), condition.addresses.end(), address);
            });
        }

        uint64_t count = 0;
        if (type()) {
            withNumberType(*type(), [&]<typename T>(T) {
                withNumberTest<T>(condition, [&](auto test) {
                    count = run([=](uintptr_t, const uint8_t* before, const uint8_t* now) { return test(before, now); });
                });
            });
            return count;
        }
        return run([&](uintptr_t, const uint8_t* before, const uint8_t* now) {
            if (condition.kind == Condition::Kind::Matches) return !search::search(now, size, condition.query.pattern).empty();
            return (memcmp(before, now, size) == 0) == (condition.kind == Condition::Kind::Unchanged);
        });
    }

    void ScanResults::back()
    {
        if (m_header.steps < 2) throw FileError("This is the first scan, there is nothing to go back to");
        // Load it before changing anything, so that a damaged file doesn't get worse
        const Header last = m_header;
        m_header.step = m_step.previous;
        m_header.end = m_step.previousEnd;
        m_header.steps--;
        if (m_header.end > last.end || m_header.step >= m_header.end) throw FileError("The results file is damaged");
        loadStep();
        writeAt(0, &m_header, sizeof(m_header));
        if (ftruncate(m_file, m_header.end) != 0) {} // it is ignored anyway
    }

    std::vector<ScanResults::Match> ScanResults::matches(size_t limit) const
    {
        std::vector<Match> out;
        for (auto& batch : m_batches) {
            if (out.size() >= limit) break;
            readPages(loadBatch(batch), size(), align(), [&](uint64_t address, auto forEachMatch) {
                forEachMatch([&](size_t offset, const uint8_t* value) {
                    if (out.size() < limit) out.push_back({address + offset, {value, value + size()}});
                });
                return out.size() < limit;
            });
        }
        return out;
    }

    std::vector<uintptr_t> scanGroup(const Scanner& scanner, const std::vector<Query>& queries, size_t within)
    {
        static const size_t MOST = 5'000'000;

        // If the same value is there twice, two of them have to be found
        std::vector<Query> unique;
        std::vector<size_t> needed;
        for (auto& query : queries) {
            auto isSame = [&](const Query& other) {
                return query.type == other.type && query.min == other.min && query.max == other.max
                    && query.pattern.bytes == other.pattern.bytes && query.pattern.mask == other.pattern.mask;
            };
            const auto it = std::find_if(unique.begin(), unique.end(), isSame);
            if (it != unique.end()) { needed[it - unique.begin()]++; continue; }
            unique.push_back(query);
            needed.push_back(1);
        }

        std::vector<std::pair<uintptr_t, size_t>> all;
        for (size_t i = 0; i < unique.size(); i++) {
            const Result found = scanner.scan(unique[i], MOST);
            if (found.count > MOST) throw std::length_error(std::format("Value {} of the group is too common", i + 1));
            for (const uintptr_t address : found.addresses) all.emplace_back(address, i);
        }
        std::sort(all.begin(), all.end());

        std::vector<uintptr_t> out;
        std::vector<size_t> seen(unique.size());
        size_t complete = 0, first = 0, added = 0;
        for (size_t last = 0; last < all.size(); last++) {
            if (++seen[all[last].second] == needed[all[last].second]) complete++;
            for (; all[last].first - all[first].first > within; first++) {
                if (seen[all[first].second]-- == needed[all[first].second]) complete--;
            }
            if (complete < unique.size()) continue;
            for (added = std::max(added, first); added <= last; added++) out.push_back(all[added].first);
        }
        out.erase(std::unique(out.begin(), out.end()), out.end());
        return out;
    }
} // namespace fatigue::scan
