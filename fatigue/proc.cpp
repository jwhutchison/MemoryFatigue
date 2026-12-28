#include <algorithm>
#include <cerrno>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <set>
#include <sstream>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include "fatigue.hpp"
#include "log.hpp"

namespace fatigue::proc {

    std::map<std::string, std::string> getStatus(pid_t pid)
    {
        std::map<std::string, std::string> status{};
        if (pid <= 0) return status;

        std::filesystem::path path = std::format("/proc/{}/status", pid);
        std::ifstream file(path);
        if (!file.is_open()) {
            // Not an error: processes can exit at any time, e.g. while searching for one
            logDebug(std::format("Could not open {}", path.c_str()));
            return status;
        }

        try {
            std::string line;
            while (std::getline(file, line)) {
                std::istringstream iss{line};

                // Get key, remove trailing : and whitespace
                std::string key;
                iss >> key;

                key = string::trim(key);
                if (key.ends_with(':')) key = key.substr(0, key.size() - 1);

                // Get value
                std::string value{""};
                std::string token;
                while (iss >> token) {
                    value += token + " ";
                }

                // Trim value
                status[key] = string::trim(value);
            }
        } catch (const std::exception& e) {
            logError(std::format("Error reading {}: {}", path.c_str(), e.what()));
        }

        return status;
    }

    std::string getStatusName(pid_t pid)
    {
        if (pid <= 0) return "";

        std::map<std::string, std::string> status = getStatus(pid);
        if (status.find("Name") != status.end()) {
            return status["Name"];
        }

        return "";
    }

    uint64_t getStartTime(pid_t pid)
    {
        std::ifstream file(std::format("/proc/{}/stat", pid));
        std::string stat;
        std::getline(file, stat, '\0');

        // The second field is the name in parentheses, and it can contain anything, so start after the last )
        const size_t nameEnd = stat.rfind(')');
        if (nameEnd == std::string::npos) return 0;

        // What follows starts at field 3, and the start time is field 22
        std::istringstream iss{stat.substr(nameEnd + 1)};
        std::string skip;
        for (int field = 3; field < 22; field++) iss >> skip;
        uint64_t startTime = 0;
        iss >> startTime;
        return startTime;
    }

    std::string getBootId()
    {
        std::string id;
        std::ifstream("/proc/sys/kernel/random/boot_id") >> id;
        return id;
    }

    /** Read /proc/[pid]/cmdline as is, with a null after each argument */
    static std::string readCmdline(pid_t pid)
    {
        if (pid <= 0) return "";

        std::ifstream file(std::format("/proc/{}/cmdline", pid));
        if (!file.is_open()) {
            // Not an error: processes can exit at any time, e.g. while searching for one
            logDebug(std::format("Could not open /proc/{}/cmdline", pid));
            return "";
        }

        return std::string(std::istreambuf_iterator<char>(file), {});
    }

    std::string getCmdline(pid_t pid)
    {
        std::string cmdline = readCmdline(pid);
        std::replace(cmdline.begin(), cmdline.end(), '\0', ' ');
        return string::trim(cmdline);
    }

    // Process ID

    pid_t getProcessId(const std::string& processName, std::function<bool(pid_t)> filter)
    {
        if (processName.empty()) return 0;

        std::error_code error;
        for (auto const& entry : std::filesystem::directory_iterator{"/proc/", error}) {
            pid_t entryPid = atoi(entry.path().filename().c_str());
            if (entryPid > 0 && filter(entryPid)) return entryPid;
        }

        return 0;
    }

    /**
     * Get this process and everything that launched it (e.g. shell, sudo)
     * What we are searching for is usually in their cmdlines as our own argument, so they would match themselves
     */
    static std::set<pid_t> getSelfAndAncestors()
    {
        std::set<pid_t> pids;
        pid_t pid = getpid();
        while (pid > 0 && pids.insert(pid).second) {
            auto status = getStatus(pid);
            pid = status.contains("PPid") ? atoi(status["PPid"].c_str()) : 0;
        }
        return pids;
    }

    static pid_t getProcessIdByCmdline(const std::string& cmdline, std::function<bool(const std::string&)> matches)
    {
        const std::set<pid_t> ignore = getSelfAndAncestors();
        return getProcessId(cmdline, [&](pid_t checkPid) {
            return !ignore.contains(checkPid) && matches(getCmdline(checkPid));
        });
    }

    pid_t getProcessId(const std::string& cmdline) {
        return getProcessIdByCmdline(cmdline, [&](const std::string& check) { return check == cmdline; });
    }

    pid_t getProcessIdByStatusName(const std::string& processName)
    {
        // The kernel truncates the status name, so do the same or long names would never match
        const std::string name = processName.substr(0, STATUS_NAME_MAX);
        return getProcessId(processName, [&](pid_t checkPid) {
            return getStatusName(checkPid) == name;
        });
    }

    pid_t getProcessIdByCmdlineEndsWith(const std::string& cmdline)
    {
        return getProcessIdByCmdline(cmdline, [&](const std::string& check) { return check.ends_with(cmdline); });
    }

    pid_t getProcessIdByCmdlineContains(const std::string& cmdline)
    {
        return getProcessIdByCmdline(cmdline, [&](const std::string& check) { return check.contains(cmdline); });
    }

    pid_t waitForProcess(std::function<pid_t()> getter, u_int timeout, u_int interval)
    {
        if (!getter) return 0;
        if (timeout <= 0) return getter();

        pid_t pid = 0;
        while (pid <= 0) {
            pid = getter();
            if (pid <= 0) {
                if (timeout-- <= 0) {
                    break;
                }
                std::this_thread::sleep_for(std::chrono::seconds(interval));
            }
        }
        return pid;
    }

    void wait(u_int ms)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(ms));
    }

    // Maps

    /** Get the file name from a Linux or Windows path */
    static std::string baseName(const std::string& path)
    {
        return path.substr(path.find_last_of("/\\") + 1);
    }

    std::vector<Map> getMaps(pid_t pid, std::function<bool(Map&)> filter)
    {
        std::vector<Map> maps{};
        if (pid <= 0) return maps;

        std::filesystem::path path = std::format("/proc/{}/maps", pid);
        std::ifstream file(path);
        if (!file.is_open()) {
            logError(std::format("Error opening {}", path.c_str()));
            return maps;
        }

        try {
            std::string line;
            while (std::getline(file, line)) {
                Map map{};
                map.pid = pid;

                // Throwaway variable for the dash
                char dash;
                // (format) start-end perms offset dev inode pathname
                std::istringstream iss{line};
                iss >> std::hex >> map.start >> dash >> map.end
                    >> map.perms >> map.offset >> map.dev
                    >> std::dec >> map.inode >> std::ws;

                // The rest of the line is the pathname, which may contain spaces
                std::getline(iss, map.name);
                const std::string deleted = " (deleted)";
                if (map.name.ends_with(deleted)) map.name.erase(map.name.size() - deleted.size());

                if (!filter || filter(map)) {
                    maps.push_back(map);
                }
            }
        } catch (const std::exception& e) {
            logError(std::format("Error reading {}: {}", path.c_str(), e.what()));
        }

        return maps;
    }

    std::vector<Map> getValidMaps(pid_t pid)
    {
        return getMaps(pid, [](Map& map) {
            return map.isValid() && !map.isAnonymous();
        });
    }

    std::vector<Map> getMaps(pid_t pid, const std::string& name)
    {
        return getMaps(pid, [&name](Map& map) {
            return map.isValid() && map.name.contains(name);
        });
    }

    std::vector<Map> getMapsEndsWith(pid_t pid, const std::string& name)
    {
        return getMaps(pid, [&name](Map& map) {
            return map.isValid() && map.name.ends_with(name);
        });
    }

    Map findMap(pid_t pid, const std::string& name)
    {
        std::vector<Map> maps = getMaps(pid, name);
        if (maps.empty()) return Map{};

        // Prefer the file name over the rest of the path, so that a folder that happens to match
        // (e.g. "Game_Data/other.dll") isn't used instead of the actual file
        for (auto& map : maps) if (baseName(map.name) == name) return map;
        for (auto& map : maps) if (baseName(map.name).contains(name)) return map;
        return maps.front();
    }

    Map findMapEndsWith(pid_t pid, const std::string& name)
    {
        std::vector<Map> maps = getMapsEndsWith(pid, name);
        if (maps.empty()) return Map{};
        return maps.front();
    }

    Map findMainMap(pid_t pid, const std::string& hint)
    {
        std::vector<Map> maps = getValidMaps(pid);

        // Names to try. For Windows processes argv[0] is a Windows path, and /proc/[pid]/exe is Wine,
        // so exe is only used as a last resort
        const std::string statusName = getStatusName(pid);
        const std::string cmdline = readCmdline(pid);
        const std::string arg0 = cmdline.substr(0, cmdline.find('\0'));

        for (const std::string& path : {statusName, arg0, hint}) {
            const std::string name = string::toLower(baseName(path));
            if (name.empty()) continue;
            for (auto& map : maps) {
                if (map.isFile() && string::toLower(baseName(map.name)) == name) return map;
            }
        }

        // The status name may be truncated
        if (statusName.size() == STATUS_NAME_MAX) {
            for (auto& map : maps) {
                if (map.isFile() && baseName(map.name).starts_with(statusName)) return map;
            }
        }

        std::error_code error;
        const std::string exe = std::filesystem::read_symlink(std::format("/proc/{}/exe", pid), error);
        for (auto& map : maps) {
            if (!exe.empty() && map.name == exe) return map;
        }

        return Map{};
    }

    // Attach and detach

    /** Yama can forbid attaching to anything but child processes, even for the same user */
    static bool isPtraceRestricted()
    {
        int scope = 0;
        std::ifstream("/proc/sys/kernel/yama/ptrace_scope") >> scope;
        return scope > 0;
    }

    bool attach(pid_t pid, std::string* reason)
    {
        auto fail = [reason](const std::string& message) {
            if (reason) *reason = message;
            else logError(message);
            return false;
        };

        if (pid <= 0) return false;

        // attach to the process, this will initiate a stop
        if(ptrace(PTRACE_ATTACH, pid, 0, 0) != 0) {
            const int error = errno;
            return fail(std::format(
                "Failed to attach to process {}: {}{}", pid, strerror(error),
                error == EPERM && geteuid() != 0 && isPtraceRestricted()
                    ? "\nkernel.yama.ptrace_scope restricts attaching; run as root or give this executable CAP_SYS_PTRACE"
                    : ""
            ));
        }

        // wait for the process to stop
        int status = 0;
        do {
            if (waitpid(pid, &status, 0) < 0) {
                if (errno == EINTR) continue;
                return fail(std::format("Failed to wait for process {}: {}", pid, strerror(errno)));
            }

            if (WIFEXITED(status) || WIFSIGNALED(status)) {
                return fail(std::format("Process {} exited while waiting for stop", pid));
            }
        } while (!WIFSTOPPED(status));

        return true;
    }

    bool detach(pid_t pid)
    {
        if (pid <= 0) return false;

        // detach from the process, this will resume the process
        return ptrace(PTRACE_DETACH, pid, 0, 0) == 0;
    }

} // namespace fatigue
