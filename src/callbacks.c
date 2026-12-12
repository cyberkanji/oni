// ─────────────────────────────────────────────────────────────
// oni — process, thread, image and handle notifications
//
// Notify routines run at PASSIVE_LEVEL up to DISPATCH_LEVEL depending on the
// source, so everything here only touches the non-paged ring and a spinlock.
// Nothing allocates, nothing waits, nothing logs through DbgPrint in the hot
// path.
// ─────────────────────────────────────────────────────────────
#include "oni.h"

extern ONI_STATE g_Oni;

static VOID copyName(WCHAR* destination, PCUNICODE_STRING source) {
  if (destination == NULL) return;
  destination[0] = L'\0';
  if (source == NULL || source->Buffer == NULL) return;

  SIZE_T chars = source->Length / sizeof(WCHAR);
  if (chars >= ONI_NAME_CHARS) chars = ONI_NAME_CHARS - 1;

  RtlCopyMemory(destination, source->Buffer, chars * sizeof(WCHAR));
  destination[chars] = L'\0';
}

static VOID emitEvent(ONI_EVENT_KIND kind, ULONG flags, ULONG pid, ULONG tid, ULONG parent,
                      ULONGLONG detail, PCUNICODE_STRING name) {
  ONI_EVENT event;
  RtlZeroMemory(&event, sizeof(event));

  event.Kind = (ULONG)kind;
  event.Flags = flags;
  event.ProcessId = pid;
  event.ThreadId = tid;
  event.ParentProcessId = parent;
  event.Detail = detail;
  event.Timestamp = (LONGLONG)KeQueryTimeStamp();
  copyName(event.Name, name);

  OniRingPush(g_Oni.Ring, &event);
}

static VOID processNotify(PEPROCESS process, HANDLE process_id, PPS_CREATE_NOTIFY_INFO info) {
  UNREFERENCED_PARAMETER(process);

  if ((g_Oni.EnabledFlags & ONI_FLAG_PROCESS) == 0) return;

  const ULONG pid = (ULONG)(ULONG_PTR)process_id;
  if (info != NULL) {
    InterlockedIncrement(&g_Oni.ProcessEvents);
    emitEvent(OniEventProcess, info->Flags, pid, 0, (ULONG)(ULONG_PTR)info->ParentProcessId,
              (ULONGLONG)(info->FileObject != NULL ? 1 : 0),
              info->ImageFileName);
  } else {
    emitEvent(OniEventProcess, 0, pid, 0, 0, 0, NULL);
  }
}

static VOID threadNotify(HANDLE process_id, HANDLE thread_id, BOOLEAN create) {
  UNREFERENCED_PARAMETER(thread_id);

  if ((g_Oni.EnabledFlags & ONI_FLAG_THREAD) == 0) return;
  if (!create) return;  // exit notifications would double the ring for no signal

  InterlockedIncrement(&g_Oni.ThreadEvents);
  emitEvent(OniEventThread, 1, (ULONG)(ULONG_PTR)process_id, (ULONG)(ULONG_PTR)thread_id, 0, 0,
            NULL);
}

static VOID imageNotify(PUNICODE_STRING full_image_name, HANDLE process_id, PIMAGE_INFO image) {
  if ((g_Oni.EnabledFlags & ONI_FLAG_IMAGE) == 0) return;
  if (image == NULL) return;

  // only the main image of a new process is interesting here; every DLL load
  // would flood the ring in a browser session
  if (image->SystemModeImage) return;

  InterlockedIncrement(&g_Oni.ImageEvents);
  emitEvent(OniEventImage, image->ImageMappedToAllPids ? 2 : 0, (ULONG)(ULONG_PTR)process_id, 0,
            0, (ULONGLONG)image->ImageBase | ((ULONGLONG)image->ImageSize << 48), full_image_name);
}

static OB_PREOP_CALLBACK_STATUS preOperation(PVOID registration_context, POB_PRE_OPERATION_INFORMATION info) {
  UNREFERENCED_PARAMETER(registration_context);

  if (info == NULL || info->Object == NULL) return OB_PREOP_SUCCESS;
  if ((g_Oni.EnabledFlags & ONI_FLAG_HANDLE) == 0) return OB_PREOP_SUCCESS;

  // We never strip access: the job is telemetry. Flipping AccessMask here would
  // silently break whichever process asked for the handle, and a monitoring
  // driver has no business doing that.
  const ULONG current_pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
  ULONG target_pid = 0;

  if (info->ObjectType == *PsProcessType) {
    target_pid = (ULONG)(ULONG_PTR)PsGetProcessId((PEPROCESS)info->Object);
  } else if (info->ObjectType == *PsThreadType) {
    target_pid = (ULONG)(ULONG_PTR)PsGetThreadProcessId((PETHREAD)info->Object);
  } else {
    return OB_PREOP_SUCCESS;
  }

  if (target_pid == current_pid) return OB_PREOP_SUCCESS;

  ULONGLONG desired = 0;
  if (info->Operation == OB_OPERATION_HANDLE_CREATE) {
    desired = info->Parameters->CreateHandleInformation.DesiredAccess;
  } else if (info->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
    desired = info->Parameters->DuplicateHandleInformation.DesiredAccess;
  }

  InterlockedIncrement(&g_Oni.HandleEvents);
  emitEvent(OniEventHandle, info->Operation, current_pid, 0, target_pid, desired, NULL);

  return OB_PREOP_SUCCESS;
}

NTSTATUS OniRegisterCallbacks(PONI_STATE state) {
  if (state == NULL) return STATUS_INVALID_PARAMETER;

  NTSTATUS status = PsSetCreateProcessNotifyRoutineEx(processNotify, FALSE);
  if (!NT_SUCCESS(status)) return status;
  state->ProcessNotifyRegistered = TRUE;

  status = PsSetCreateThreadNotifyRoutine(threadNotify);
  if (!NT_SUCCESS(status)) {
    OniUnregisterCallbacks(state);
    return status;
  }
  state->ThreadNotifyRegistered = TRUE;

  status = PsSetLoadImageNotifyRoutine(imageNotify);
  if (!NT_SUCCESS(status)) {
    OniUnregisterCallbacks(state);
    return status;
  }
  state->ImageNotifyRegistered = TRUE;

  OB_OPERATION_REGISTRATION operations[2];
  RtlZeroMemory(operations, sizeof(operations));

  operations[0].ObjectType = PsProcessType;
  operations[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
  operations[0].PreOperation = preOperation;
  operations[0].PostOperation = NULL;

  operations[1].ObjectType = PsThreadType;
  operations[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
  operations[1].PreOperation = preOperation;
  operations[1].PostOperation = NULL;

  OB_CALLBACK_REGISTRATION registration;
  RtlZeroMemory(&registration, sizeof(registration));
  registration.Version = (USHORT)OB_FLT_REGISTRATION_VERSION;
  registration.OperationRegistrationCount = 2;
  registration.RegistrationContext = state;
  registration.OperationRegistration = operations;

  UNICODE_STRING altitude;
  RtlInitUnicodeString(&altitude, ONI_ALTITUDE);
  registration.Altitude = altitude;

  status = ObRegisterCallbacks(&registration, &state->ObRegistration);
  if (!NT_SUCCESS(status)) {
    state->ObRegistration = NULL;
    // a driver without a valid signature cannot register object callbacks;
    // the other three sources stay live rather than the whole load failing
    state->ObRegistered = FALSE;
    return STATUS_SUCCESS;
  }

  state->ObRegistered = TRUE;
  return STATUS_SUCCESS;
}

VOID OniUnregisterCallbacks(PONI_STATE state) {
  if (state == NULL) return;

  if (state->ObRegistered && state->ObRegistration != NULL) {
    ObUnRegisterCallbacks(state->ObRegistration);
    state->ObRegistration = NULL;
    state->ObRegistered = FALSE;
  }
  if (state->ImageNotifyRegistered) {
    PsRemoveLoadImageNotifyRoutine(imageNotify);
    state->ImageNotifyRegistered = FALSE;
  }
  if (state->ThreadNotifyRegistered) {
    PsRemoveCreateThreadNotifyRoutine(threadNotify);
    state->ThreadNotifyRegistered = FALSE;
  }
  if (state->ProcessNotifyRegistered) {
    PsSetCreateProcessNotifyRoutineEx(processNotify, TRUE);
    state->ProcessNotifyRegistered = FALSE;
  }
}
