// ─────────────────────────────────────────────────────────────
// oni_abi.h — the contract between oni.sys and onictl.exe
//
// Nothing in here includes a kernel-only header, so the same definitions
// compile on both sides of the boundary. Keep the packing and the field order
// identical or the IOCTL payloads stop matching.
// ─────────────────────────────────────────────────────────────
#pragma once

#ifndef CTL_CODE
#define CTL_CODE(DeviceType, Function, Method, Access) \
  (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
#endif

#define ONI_MAX_EVENTS 256
#define ONI_NAME_CHARS 64
#define ONI_VERSION 0x00010000

#define ONI_IOCTL_GET_STATS \
  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define ONI_IOCTL_GET_VERSION \
  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define ONI_IOCTL_SET_FLAGS \
  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define ONI_IOCTL_CLEAR_EVENTS \
  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define ONI_IOCTL_GET_AUDIT \
  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define ONI_IOCTL_GET_MODULES \
  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)
// METHOD_NEITHER on purpose: this is the path that has to probe the caller's
// buffers before touching them, which is the whole point of the exercise
#define ONI_IOCTL_READ_EVENTS \
  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_NEITHER, FILE_ANY_ACCESS)

#define ONI_FLAG_PROCESS 0x00000001
#define ONI_FLAG_THREAD 0x00000002
#define ONI_FLAG_IMAGE 0x00000004
#define ONI_FLAG_HANDLE 0x00000008

#define ONI_FLAG_ALL (ONI_FLAG_PROCESS | ONI_FLAG_THREAD | ONI_FLAG_IMAGE | ONI_FLAG_HANDLE)

typedef enum _ONI_EVENT_KIND {
  OniEventNone = 0,
  OniEventProcess = 1,
  OniEventThread = 2,
  OniEventImage = 3,
  OniEventHandle = 4,
  OniEventBlocked = 5,
} ONI_EVENT_KIND;

#pragma pack(push, 1)

typedef struct _ONI_EVENT {
  LONGLONG Sequence;
  LONGLONG Timestamp;   // KeQuerySystemTime, 100 ns units, UTC
  ULONG Kind;
  ULONG Flags;
  ULONG ProcessId;
  ULONG ThreadId;
  ULONG ParentProcessId;
  ULONG Reserved;
  ULONGLONG Detail;     // image size, handle access mask, status — depends on Kind
  WCHAR Name[ONI_NAME_CHARS];
} ONI_EVENT, *PONI_EVENT;

typedef struct _ONI_STATS {
  ULONG Version;
  ULONG EnabledFlags;
  ULONG EventCount;
  ULONG ProcessEvents;
  ULONG ThreadEvents;
  ULONG ImageEvents;
  ULONG HandleEvents;
  ULONG BlockedHandles;
  LONGLONG StartedAt;
  LONGLONG UtcNow;
} ONI_STATS, *PONI_STATS;

typedef struct _ONI_AUDIT {
  ULONG VirtualizationBasedSecurity;
  ULONG HvciEnabled;
  ULONG SecureBootEnabled;
  ULONG TestSigningEnabled;
  ULONG ModuleCount;
  ULONG BlocklistedModules;
  ULONG Reserved;
  WCHAR FirstBlocklisted[ONI_NAME_CHARS];
} ONI_AUDIT, *PONI_AUDIT;

typedef struct _ONI_MODULE {
  ULONG ImageSize;
  ULONG Flags;
  ULONGLONG ImageBase;
  WCHAR Name[ONI_NAME_CHARS];
} ONI_MODULE, *PONI_MODULE;

typedef struct _ONI_MODULE_LIST {
  ULONG Count;
  ULONG Blocklisted;
  ONI_MODULE Entries[1];
} ONI_MODULE_LIST, *PONI_MODULE_LIST;

typedef struct _ONI_READ_REQUEST {
  ULONGLONG AfterSequence;  // 0 = start from the oldest retained event
  ULONG MaxEvents;
  ULONG Reserved;
} ONI_READ_REQUEST, *PONI_READ_REQUEST;

typedef struct _ONI_READ_REPLY {
  ULONG Count;
  ULONG Dropped;
  ULONGLONG NextSequence;
  ONI_EVENT Events[1];
} ONI_READ_REPLY, *PONI_READ_REPLY;

#pragma pack(pop)
