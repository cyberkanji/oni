// ─────────────────────────────────────────────────────────────
// onictl — user-mode client for the oni driver
//
//   onictl version
//   onictl stats
//   onictl audit
//   onictl modules [--blocklisted]
//   onictl events [--follow] [--count N]
//   onictl flags 0xF
//   onictl clear
//
// Exit codes: 0 ok, 1 usage, 2 open failed, 3 ioctl failed.
// ─────────────────────────────────────────────────────────────
#include <windows.h>
#include <winioctl.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "oni_abi.h"

namespace {

HANDLE g_device = INVALID_HANDLE_VALUE;

bool openDevice() {
  g_device = CreateFileW(L"\\\\.\\Oni", GENERIC_READ | GENERIC_WRITE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
  if (g_device == INVALID_HANDLE_VALUE) {
    std::printf("onictl: cannot open \\\\.\\Oni (error %lu) - is the oni service running?\n",
                GetLastError());
    return false;
  }
  return true;
}

template <typename T>
bool buffered(DWORD code, const void* input, DWORD input_length, T& output) {
  DWORD returned = 0;
  const BOOL ok = DeviceIoControl(g_device, code, const_cast<void*>(input), input_length, &output,
                                 static_cast<DWORD>(sizeof(T)), &returned, nullptr);
  if (!ok) {
    std::printf("onictl: ioctl 0x%08lX failed (error %lu)\n", code, GetLastError());
    return false;
  }
  if (returned != sizeof(T)) {
    std::printf("onictl: ioctl 0x%08lX returned %lu bytes, expected %zu\n", code, returned,
                sizeof(T));
    return false;
  }
  return true;
}

bool bufferedVoid(DWORD code, const void* input, DWORD input_length) {
  DWORD returned = 0;
  if (!DeviceIoControl(g_device, code, const_cast<void*>(input), input_length, nullptr, 0,
                       &returned, nullptr)) {
    std::printf("onictl: ioctl 0x%08lX failed (error %lu)\n", code, GetLastError());
    return false;
  }
  return true;
}

std::string narrow(const wchar_t* text) {
  if (text == nullptr || text[0] == L'\0') return {};
  const int needed = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
  if (needed <= 1) return {};
  std::string out(static_cast<std::size_t>(needed), '\0');
  WideCharToMultiByte(CP_UTF8, 0, text, -1, out.data(), needed, nullptr, nullptr);
  out.pop_back();
  return out;
}

const char* kindName(ULONG kind) {
  switch (kind) {
    case OniEventProcess: return "process";
    case OniEventThread: return "thread";
    case OniEventImage: return "image";
    case OniEventHandle: return "handle";
    case OniEventBlocked: return "blocked";
    default: return "none";
  }
}

int commandVersion() {
  ULONG version = 0;
  if (!buffered(ONI_IOCTL_GET_VERSION, nullptr, 0, version)) return 3;
  std::printf("oni %lu.%lu.%lu (0x%08lX)\n", (version >> 16) & 0xFF, (version >> 8) & 0xFF,
              version & 0xFF, version);
  return 0;
}

int commandStats() {
  ONI_STATS stats{};
  if (!buffered(ONI_IOCTL_GET_STATS, nullptr, 0, stats)) return 3;

  std::printf("version     0x%08lX\n", stats.Version);
  std::printf("flags       0x%08lX", stats.EnabledFlags);
  if (stats.EnabledFlags & ONI_FLAG_PROCESS) std::printf(" process");
  if (stats.EnabledFlags & ONI_FLAG_THREAD) std::printf(" thread");
  if (stats.EnabledFlags & ONI_FLAG_IMAGE) std::printf(" image");
  if (stats.EnabledFlags & ONI_FLAG_HANDLE) std::printf(" handle");
  std::printf("\n");
  std::printf("events      %lu (process %lu, thread %lu, image %lu, handle %lu)\n", stats.EventCount,
              stats.ProcessEvents, stats.ThreadEvents, stats.ImageEvents, stats.HandleEvents);
  std::printf("blocked     %lu\n", stats.BlockedHandles);
  std::printf("started     %lld\n", stats.StartedAt);
  std::printf("now         %lld\n", stats.UtcNow);
  return 0;
}

int commandAudit() {
  ONI_AUDIT audit{};
  if (!buffered(ONI_IOCTL_GET_AUDIT, nullptr, 0, audit)) return 3;

  std::printf("vbs           %s\n", audit.VirtualizationBasedSecurity ? "on" : "off");
  std::printf("hvci          %s\n", audit.HvciEnabled ? "on" : "off");
  std::printf("secure boot   %s\n", audit.SecureBootEnabled ? "on" : "off");
  std::printf("test signing  %s\n", audit.TestSigningEnabled ? "on" : "off");
  std::printf("modules       %lu\n", audit.ModuleCount);
  std::printf("blocklisted   %lu", audit.BlocklistedModules);
  if (audit.BlocklistedModules > 0) {
    std::printf(" (%s)", narrow(audit.FirstBlocklisted).c_str());
  }
  std::printf("\n");
  return 0;
}

int commandModules(bool only_blocklisted) {
  // size the request from a first call with a small buffer
  std::vector<unsigned char> buffer(4096);
  DWORD returned = 0;

  for (int attempt = 0; attempt < 4; ++attempt) {
    const BOOL ok = DeviceIoControl(g_device, ONI_IOCTL_GET_MODULES, nullptr, 0, buffer.data(),
                                   static_cast<DWORD>(buffer.size()), &returned, nullptr);
    if (ok) break;

    const DWORD error = GetLastError();
    if (error != ERROR_INSUFFICIENT_BUFFER && error != ERROR_MORE_DATA) {
      std::printf("onictl: modules ioctl failed (error %lu)\n", error);
      return 3;
    }
    buffer.resize(buffer.size() * 2);
  }

  const ONI_MODULE_LIST* list = reinterpret_cast<const ONI_MODULE_LIST*>(buffer.data());
  ULONG shown = 0;
  for (ULONG i = 0; i < list->Count; ++i) {
    const ONI_MODULE& module = list->Entries[i];
    if (only_blocklisted && module.Flags == 0) continue;
    std::printf("%016llX %8lX %s%s\n", module.ImageBase, module.ImageSize,
                narrow(module.Name).c_str(), module.Flags ? "  <-- blocklisted" : "");
    ++shown;
  }
  std::printf("\n%lu module(s), %lu shown\n", list->Count, shown);
  return 0;
}

int commandEvents(bool follow, unsigned count) {
  ONI_READ_REQUEST request{};
  request.AfterSequence = 0;
  request.MaxEvents = 0;

  // the reply is header + up to 256 events; one allocation, reused every poll
  std::vector<unsigned char> buffer(sizeof(ONI_READ_REPLY) + sizeof(ONI_EVENT) * ONI_MAX_EVENTS);

  for (unsigned iteration = 0; iteration < count; ++iteration) {
    DWORD returned = 0;
    const BOOL ok = DeviceIoControl(g_device, ONI_IOCTL_READ_EVENTS, &request, sizeof(request),
                                   buffer.data(), static_cast<DWORD>(buffer.size()), &returned,
                                   nullptr);
    if (!ok) {
      std::printf("onictl: events ioctl failed (error %lu)\n", GetLastError());
      return 3;
    }

    const ONI_READ_REPLY* reply = reinterpret_cast<const ONI_READ_REPLY*>(buffer.data());
    for (ULONG i = 0; i < reply->Count; ++i) {
      const ONI_EVENT& event = reply->Events[i];
      std::printf("%8lld  %-7s pid %-6lu tid %-6lu ppid %-6lu detail 0x%llX %s\n", event.Sequence,
                  kindName(event.Kind), event.ProcessId, event.ThreadId, event.ParentProcessId,
                  event.Detail, narrow(event.Name).c_str());
    }
    request.AfterSequence = reply->NextSequence;

    if (!follow) break;
    if (reply->Count == 0) Sleep(250);
  }
  return 0;
}

int commandFlags(const char* text) {
  char* end = nullptr;
  const unsigned long flags = std::strtoul(text, &end, 0);
  if (end == text) {
    std::printf("onictl: flags expects a number, got '%s'\n", text);
    return 1;
  }
  const ULONG value = static_cast<ULONG>(flags) & ONI_FLAG_ALL;
  if (!bufferedVoid(ONI_IOCTL_SET_FLAGS, &value, sizeof(value))) return 3;
  std::printf("flags 0x%08lX\n", value);
  return 0;
}

int commandClear() {
  if (!bufferedVoid(ONI_IOCTL_CLEAR_EVENTS, nullptr, 0)) return 3;
  std::printf("counters cleared\n");
  return 0;
}

void usage() {
  std::printf(
      "usage: onictl <command>\n"
      "\n"
      "  version                 driver version\n"
      "  stats                   counters and enabled sources\n"
      "  audit                   VBS / HVCI / secure boot / module audit\n"
      "  modules [--blocklisted] loaded kernel modules\n"
      "  events [--follow] [--count N]\n"
      "  flags <hex>             enable sources (1 process, 2 thread, 4 image, 8 handle)\n"
      "  clear                   reset counters\n");
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    usage();
    return 1;
  }

  const std::string command = argv[1];
  if (command == "--help" || command == "-h" || command == "help") {
    usage();
    return 0;
  }

  if (!openDevice()) return 2;

  int result = 1;
  if (command == "version") {
    result = commandVersion();
  } else if (command == "stats") {
    result = commandStats();
  } else if (command == "audit") {
    result = commandAudit();
  } else if (command == "modules") {
    const bool only_blocklisted = argc > 2 && std::strcmp(argv[2], "--blocklisted") == 0;
    result = commandModules(only_blocklisted);
  } else if (command == "events") {
    bool follow = false;
    unsigned count = 1;
    for (int i = 2; i < argc; ++i) {
      if (std::strcmp(argv[i], "--follow") == 0) {
        follow = true;
      } else if (std::strcmp(argv[i], "--count") == 0 && i + 1 < argc) {
        count = static_cast<unsigned>(std::strtoul(argv[++i], nullptr, 0));
      }
    }
    result = commandEvents(follow, count == 0 ? 1 : count);
  } else if (command == "flags") {
    result = argc > 2 ? commandFlags(argv[2]) : (usage(), 1);
  } else if (command == "clear") {
    result = commandClear();
  } else {
    std::printf("onictl: unknown command '%s'\n", command.c_str());
    usage();
    result = 1;
  }

  CloseHandle(g_device);
  return result;
}
