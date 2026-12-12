// ─────────────────────────────────────────────────────────────
// oni — IRP dispatch
// ─────────────────────────────────────────────────────────────
#include "oni.h"

extern ONI_STATE g_Oni;

static NTSTATUS completeIrp(PIRP irp, NTSTATUS status, ULONG_PTR information) {
  irp->IoStatus.Status = status;
  irp->IoStatus.Information = information;
  IoCompleteRequest(irp, IO_NO_INCREMENT);
  return status;
}

NTSTATUS OniDispatchCreate(PDEVICE_OBJECT device, PIRP irp) {
  UNREFERENCED_PARAMETER(device);
  return completeIrp(irp, STATUS_SUCCESS, 0);
}

NTSTATUS OniDispatchClose(PDEVICE_OBJECT device, PIRP irp) {
  UNREFERENCED_PARAMETER(device);
  return completeIrp(irp, STATUS_SUCCESS, 0);
}

// METHOD_BUFFERED handlers: the I/O manager already copied the caller's bytes
// into SystemBuffer, so no probe is needed and probing here would be wrong —
// SystemBuffer is kernel memory.
static NTSTATUS handleBuffered(PIRP irp, PIO_STACK_LOCATION stack) {
  const ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
  const ULONG input_length = stack->Parameters.DeviceIoControl.InputBufferLength;
  const ULONG output_length = stack->Parameters.DeviceIoControl.OutputBufferLength;
  PVOID buffer = irp->AssociatedIrp.SystemBuffer;

  switch (code) {
    case ONI_IOCTL_GET_VERSION: {
      if (output_length < sizeof(ULONG)) return completeIrp(irp, STATUS_BUFFER_TOO_SMALL, 0);
      *(ULONG*)buffer = ONI_VERSION;
      return completeIrp(irp, STATUS_SUCCESS, sizeof(ULONG));
    }

    case ONI_IOCTL_GET_STATS: {
      if (output_length < sizeof(ONI_STATS)) return completeIrp(irp, STATUS_BUFFER_TOO_SMALL, 0);
      ONI_STATS* stats = (ONI_STATS*)buffer;
      RtlZeroMemory(stats, sizeof(*stats));
      stats->Version = ONI_VERSION;
      stats->EnabledFlags = (ULONG)g_Oni.EnabledFlags;
      stats->ProcessEvents = (ULONG)InterlockedCompareExchange(&g_Oni.ProcessEvents, 0, 0);
      stats->ThreadEvents = (ULONG)InterlockedCompareExchange(&g_Oni.ThreadEvents, 0, 0);
      stats->ImageEvents = (ULONG)InterlockedCompareExchange(&g_Oni.ImageEvents, 0, 0);
      stats->HandleEvents = (ULONG)InterlockedCompareExchange(&g_Oni.HandleEvents, 0, 0);
      stats->BlockedHandles = (ULONG)InterlockedCompareExchange(&g_Oni.BlockedHandles, 0, 0);
      stats->StartedAt = g_Oni.StartedAt;
      stats->EventCount = stats->ProcessEvents + stats->ThreadEvents + stats->ImageEvents +
                          stats->HandleEvents;
      stats->UtcNow = (LONGLONG)KeQueryTimeStamp();
      return completeIrp(irp, STATUS_SUCCESS, sizeof(ONI_STATS));
    }

    case ONI_IOCTL_SET_FLAGS: {
      if (input_length < sizeof(ULONG) || buffer == NULL) {
        return completeIrp(irp, STATUS_INVALID_PARAMETER, 0);
      }
      const ULONG flags = *(ULONG*)buffer & ONI_FLAG_ALL;
      InterlockedExchange(&g_Oni.EnabledFlags, (LONG)flags);
      return completeIrp(irp, STATUS_SUCCESS, 0);
    }

    case ONI_IOCTL_CLEAR_EVENTS: {
      // the ring is append-only; a "clear" is expressed by moving the reader's
      // cursor forward, so the caller gets the current sequence and stops there
      ULONGLONG next = 0;
      OniRingSnapshot(g_Oni.Ring, NULL, 0, 0, &next);
      InterlockedExchange(&g_Oni.ProcessEvents, 0);
      InterlockedExchange(&g_Oni.ThreadEvents, 0);
      InterlockedExchange(&g_Oni.ImageEvents, 0);
      InterlockedExchange(&g_Oni.HandleEvents, 0);
      InterlockedExchange(&g_Oni.BlockedHandles, 0);
      return completeIrp(irp, STATUS_SUCCESS, 0);
    }

    case ONI_IOCTL_GET_AUDIT: {
      if (output_length < sizeof(ONI_AUDIT)) return completeIrp(irp, STATUS_BUFFER_TOO_SMALL, 0);
      OniQueryAudit((PONI_AUDIT)buffer);
      return completeIrp(irp, STATUS_SUCCESS, sizeof(ONI_AUDIT));
    }

    case ONI_IOCTL_GET_MODULES: {
      ONI_MODULE_LIST* list = NULL;
      ULONG bytes = 0;
      const NTSTATUS status = OniEnumerateModules(&list, &bytes);
      if (!NT_SUCCESS(status)) return completeIrp(irp, status, 0);

      if (bytes > output_length) {
        ExFreePoolWithTag(list, 'inoM');
        return completeIrp(irp, STATUS_BUFFER_TOO_SMALL, 0);
      }

      RtlCopyMemory(buffer, list, bytes);
      ExFreePoolWithTag(list, 'inoM');
      return completeIrp(irp, STATUS_SUCCESS, bytes);
    }

    default:
      return completeIrp(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
  }
}

// METHOD_NEITHER: the buffers are raw user-mode addresses. Probe both under
// SEH, keep every length bounded, and copy only after the probe passes. A
// caller that hands over a kernel address gets STATUS_ACCESS_VIOLATION from the
// probe instead of a silent arbitrary read.
static NTSTATUS handleReadEvents(PIRP irp, PIO_STACK_LOCATION stack) {
  const ULONG input_length = stack->Parameters.DeviceIoControl.InputBufferLength;
  const ULONG output_length = stack->Parameters.DeviceIoControl.OutputBufferLength;
  PVOID input = stack->Parameters.DeviceIoControl.Type3InputBuffer;
  PVOID output = irp->UserBuffer;

  if (input == NULL || output == NULL) return completeIrp(irp, STATUS_INVALID_PARAMETER, 0);
  if (input_length < sizeof(ONI_READ_REQUEST)) return completeIrp(irp, STATUS_INVALID_PARAMETER, 0);
  if (output_length <= (ULONG)FIELD_OFFSET(ONI_READ_REPLY, Events)) {
    return completeIrp(irp, STATUS_BUFFER_TOO_SMALL, 0);
  }

  ONI_READ_REQUEST request;
  NTSTATUS status = STATUS_SUCCESS;

  __try {
    ProbeForRead(input, sizeof(ONI_READ_REQUEST), sizeof(ULONG));
    RtlCopyMemory(&request, input, sizeof(ONI_READ_REQUEST));

    ProbeForWrite(output, output_length, sizeof(ULONG));

    ULONG capacity = (output_length - (ULONG)FIELD_OFFSET(ONI_READ_REPLY, Events)) / sizeof(ONI_EVENT);
    if (capacity > ONI_MAX_EVENTS) capacity = ONI_MAX_EVENTS;
    if (request.MaxEvents != 0 && request.MaxEvents < capacity) capacity = request.MaxEvents;

    // the reply header is written straight into the caller's buffer; the events
    // land after it, so the temporary lives on the stack for one page crop
    ONI_READ_REPLY header;
    RtlZeroMemory(&header, FIELD_OFFSET(ONI_READ_REPLY, Events));

    ONI_EVENT events[ONI_MAX_EVENTS];
    ULONGLONG next = request.AfterSequence;
    const ULONG copied =
        OniRingSnapshot(g_Oni.Ring, events, capacity, request.AfterSequence, &next);

    header.Count = copied;
    header.NextSequence = next;
    header.Dropped = 0;

    RtlCopyMemory(output, &header, FIELD_OFFSET(ONI_READ_REPLY, Events));
    if (copied > 0) {
      RtlCopyMemory((PUCHAR)output + FIELD_OFFSET(ONI_READ_REPLY, Events), events,
                    (SIZE_T)copied * sizeof(ONI_EVENT));
    }

    status = STATUS_SUCCESS;
    return completeIrp(irp, status,
                       FIELD_OFFSET(ONI_READ_REPLY, Events) + copied * (ULONG)sizeof(ONI_EVENT));
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    status = GetExceptionCode();
    if (NT_SUCCESS(status)) status = STATUS_ACCESS_VIOLATION;
    return completeIrp(irp, status, 0);
  }
}

NTSTATUS OniDispatchDeviceControl(PDEVICE_OBJECT device, PIRP irp) {
  UNREFERENCED_PARAMETER(device);

  PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
  if (stack->Parameters.DeviceIoControl.IoControlCode == ONI_IOCTL_READ_EVENTS) {
    return handleReadEvents(irp, stack);
  }
  return handleBuffered(irp, stack);
}
