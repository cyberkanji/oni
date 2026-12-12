// ─────────────────────────────────────────────────────────────
// oni — policy audit and loaded-module enumeration
// ─────────────────────────────────────────────────────────────
#include "oni.h"

// ZwQuerySystemInformation is not declared in ntddk.h; WDM samples declare it
// locally for the same reason.
NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(ULONG system_information_class,
                                                 PVOID system_information, ULONG length,
                                                 PULONG return_length);

#define ONI_SYSTEM_MODULE_INFORMATION 11

typedef struct _ONI_RTL_PROCESS_MODULE {
  HANDLE Section;
  PVOID MappedBase;
  PVOID ImageBase;
  ULONG ImageSize;
  ULONG Flags;
  USHORT LoadOrderIndex;
  USHORT InitOrderIndex;
  USHORT LoadCount;
  USHORT OffsetToFileName;
  UCHAR FullPathName[256];
} ONI_RTL_PROCESS_MODULE;

typedef struct _ONI_RTL_PROCESS_MODULES {
  ULONG NumberOfModules;
  ONI_RTL_PROCESS_MODULE Modules[1];
} ONI_RTL_PROCESS_MODULES;

// File names of publicly documented BYOVD candidates. The match is reported,
// never blocked: a driver that blocks by name is beaten by a one-byte patch to
// the name, and a telemetry driver has no business denying loads anyway.
static const PCSTR kBlocklist[] = {
    "gdrv.sys",     "iqvw64e.sys",   "rtcore64.sys", "msio64.sys",      "asusio.sys",
    "ene.sys",      "winio.sys",     "inpoutx64.sys", "dbk64.sys",      "kprocesshacker.sys",
    "physmem.sys",  "asmmap64.sys",  "speedfan.sys", "cpuz149_x64.sys", "nvflash.sys",
};

#define ONI_BLOCKLIST_COUNT (sizeof(kBlocklist) / sizeof(kBlocklist[0]))

static BOOLEAN equalsNoCase(PCSTR left, PCSTR right) {
  if (left == NULL || right == NULL) return FALSE;
  for (;;) {
    CHAR a = *left++;
    CHAR b = *right++;
    if (a >= 'A' && a <= 'Z') a = (CHAR)(a + ('a' - 'A'));
    if (b >= 'A' && b <= 'Z') b = (CHAR)(b + ('a' - 'A'));
    if (a != b) return FALSE;
    if (a == '\0') return TRUE;
  }
}

static BOOLEAN isBlocklisted(PCSTR file_name) {
  if (file_name == NULL) return FALSE;
  for (ULONG i = 0; i < ONI_BLOCKLIST_COUNT; ++i) {
    if (equalsNoCase(file_name, kBlocklist[i])) return TRUE;
  }
  return FALSE;
}

static HANDLE openKey(PCWSTR path) {
  UNICODE_STRING name;
  RtlInitUnicodeString(&name, path);

  OBJECT_ATTRIBUTES attributes;
  InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL,
                             NULL);

  HANDLE key = NULL;
  if (!NT_SUCCESS(ZwOpenKey(&key, KEY_READ | KEY_WOW64_64KEY, &attributes))) return NULL;
  return key;
}

static ULONG readDword(HANDLE key, PCWSTR value_name, ULONG fallback) {
  if (key == NULL || value_name == NULL) return fallback;

  UCHAR buffer[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)];
  UNICODE_STRING name;
  RtlInitUnicodeString(&name, value_name);

  ULONG length = 0;
  if (!NT_SUCCESS(ZwQueryValueKey(key, &name, KeyValuePartialInformation, buffer, sizeof(buffer),
                                  &length))) {
    return fallback;
  }

  const KEY_VALUE_PARTIAL_INFORMATION* info = (const KEY_VALUE_PARTIAL_INFORMATION*)buffer;
  if (info->Type != REG_DWORD || info->DataLength < sizeof(ULONG)) return fallback;
  return *(const ULONG*)info->Data;
}

// Test signing is not a DWORD anywhere; the loader records it as a token inside
// the REG_MULTI_SZ SystemStartOptions value.
static BOOLEAN startOptionsContain(PCWSTR token) {
  HANDLE key = openKey(L"\\Registry\\Machine\\System\\CurrentControlSet\\Control");
  if (key == NULL) return FALSE;

  UCHAR buffer[1024];
  UNICODE_STRING name;
  RtlInitUnicodeString(&name, L"SystemStartOptions");

  ULONG length = 0;
  const NTSTATUS status =
      ZwQueryValueKey(key, &name, KeyValuePartialInformation, buffer, sizeof(buffer), &length);
  ZwClose(key);
  if (!NT_SUCCESS(status)) return FALSE;

  const KEY_VALUE_PARTIAL_INFORMATION* info = (const KEY_VALUE_PARTIAL_INFORMATION*)buffer;
  if (info->Type != REG_MULTI_SZ) return FALSE;

  const WCHAR* cursor = (const WCHAR*)info->Data;
  const WCHAR* end = cursor + (info->DataLength / sizeof(WCHAR));
  const SIZE_T token_chars = wcslen(token);

  while (cursor < end && *cursor != L'\0') {
    SIZE_T length_here = 0;
    while (cursor + length_here < end && cursor[length_here] != L'\0') ++length_here;

    if (length_here == token_chars) {
      BOOLEAN match = TRUE;
      for (SIZE_T i = 0; i < token_chars; ++i) {
        WCHAR a = cursor[i];
        if (a >= L'a' && a <= L'z') a = (WCHAR)(a - (L'a' - L'A'));
        if (a != token[i]) {
          match = FALSE;
          break;
        }
      }
      if (match) return TRUE;
    }

    cursor += length_here + 1;
  }

  return FALSE;
}

VOID OniQueryAudit(PONI_AUDIT audit) {
  if (audit == NULL) return;
  RtlZeroMemory(audit, sizeof(*audit));

  HANDLE device_guard = openKey(
      L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\DeviceGuard");
  if (device_guard != NULL) {
    audit->VirtualizationBasedSecurity = readDword(device_guard, L"EnableVirtualizationBasedSecurity", 0);
    ZwClose(device_guard);
  }

  HANDLE hvci = openKey(
      L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\"
      L"HypervisorEnforcedCodeIntegrity");
  if (hvci != NULL) {
    audit->HvciEnabled = readDword(hvci, L"Enabled", 0);
    ZwClose(hvci);
  }

  HANDLE secure_boot =
      openKey(L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\SecureBoot\\State");
  if (secure_boot != NULL) {
    audit->SecureBootEnabled = readDword(secure_boot, L"UEFISecureBootEnabled", 0);
    ZwClose(secure_boot);
  }

  audit->TestSigningEnabled = startOptionsContain(L"TESTSIGNING") ? 1 : 0;

  ONI_MODULE_LIST* modules = NULL;
  ULONG bytes = 0;
  if (NT_SUCCESS(OniEnumerateModules(&modules, &bytes)) && modules != NULL) {
    audit->ModuleCount = modules->Count;
    audit->BlocklistedModules = modules->Blocklisted;

    for (ULONG i = 0; i < modules->Count; ++i) {
      if (modules->Entries[i].Flags == 0) continue;

      SIZE_T chars = 0;
      while (chars < ONI_NAME_CHARS - 1 && modules->Entries[i].Name[chars] != L'\0') ++chars;
      RtlCopyMemory(audit->FirstBlocklisted, modules->Entries[i].Name, chars * sizeof(WCHAR));
      audit->FirstBlocklisted[chars] = L'\0';
      break;
    }

    ExFreePoolWithTag(modules, 'inoM');
  }
}

NTSTATUS OniEnumerateModules(ONI_MODULE_LIST** list, ULONG* bytes) {
  if (list == NULL || bytes == NULL) return STATUS_INVALID_PARAMETER;
  *list = NULL;
  *bytes = 0;

  ULONG needed = 0;
  NTSTATUS status = ZwQuerySystemInformation(ONI_SYSTEM_MODULE_INFORMATION, NULL, 0, &needed);
  if (status != STATUS_INFO_LENGTH_MISMATCH && !NT_SUCCESS(status)) return status;
  if (needed == 0) needed = 0x10000;

  // one retry: the module list grows between the size query and the read on a
  // busy machine, and that is not a reason to fail the caller
  for (ULONG attempt = 0; attempt < 2; ++attempt) {
    const ULONG buffer_size = needed + 0x2000;
    ONI_RTL_PROCESS_MODULES* raw =
        (ONI_RTL_PROCESS_MODULES*)ExAllocatePoolZero(NonPagedPoolNx, buffer_size, 'inoM');
    if (raw == NULL) return STATUS_INSUFFICIENT_RESOURCES;

    ULONG returned = 0;
    status = ZwQuerySystemInformation(ONI_SYSTEM_MODULE_INFORMATION, raw, buffer_size, &returned);
    if (status == STATUS_INFO_LENGTH_MISMATCH) {
      ExFreePoolWithTag(raw, 'inoM');
      needed = returned + 0x2000;
      continue;
    }
    if (!NT_SUCCESS(status)) {
      ExFreePoolWithTag(raw, 'inoM');
      return status;
    }

    const ULONG count = raw->NumberOfModules;
    if (count == 0 || count > 4096) {
      ExFreePoolWithTag(raw, 'inoM');
      return STATUS_INVALID_DEVICE_STATE;
    }

    const SIZE_T total = FIELD_OFFSET(ONI_MODULE_LIST, Entries) + (SIZE_T)count * sizeof(ONI_MODULE);
    ONI_MODULE_LIST* output = (ONI_MODULE_LIST*)ExAllocatePoolZero(NonPagedPoolNx, total, 'inoM');
    if (output == NULL) {
      ExFreePoolWithTag(raw, 'inoM');
      return STATUS_INSUFFICIENT_RESOURCES;
    }

    output->Count = count;
    for (ULONG i = 0; i < count; ++i) {
      const ONI_RTL_PROCESS_MODULE* module = &raw->Modules[i];
      ONI_MODULE* entry = &output->Entries[i];

      entry->ImageBase = (ULONGLONG)(ULONG_PTR)module->ImageBase;
      entry->ImageSize = module->ImageSize;
      entry->Flags = 0;

      // FullPathName is a narrow string; widen it for the IOCTL contract. The
      // file name starts at OffsetToFileName, the directory part is dropped so
      // the blocklist compare stays a name compare.
      const char* name = (const char*)module->FullPathName + module->OffsetToFileName;
      ULONG chars = 0;
      while (name[chars] != '\0' && chars < ONI_NAME_CHARS - 1) {
        entry->Name[chars] = (WCHAR)(UCHAR)name[chars];
        ++chars;
      }
      entry->Name[chars] = L'\0';

      if (isBlocklisted(name)) {
        entry->Flags = 1;
        ++output->Blocklisted;
      }
    }

    ExFreePoolWithTag(raw, 'inoM');
    *list = output;
    *bytes = (ULONG)total;
    return STATUS_SUCCESS;
  }

  return STATUS_INFO_LENGTH_MISMATCH;
}
