// ─────────────────────────────────────────────────────────────
// oni — kernel-side definitions
// ─────────────────────────────────────────────────────────────
#pragma once

#include <ntddk.h>

#include "oni_abi.h"

#define ONI_DEVICE_NAME L"\\Device\\Oni"
#define ONI_SYMLINK_NAME L"\\DosDevices\\Oni"
#define ONI_ALTITUDE L"321000"

typedef struct _ONI_RING ONI_RING;

// One definition of "now" for every file: UTC in 100 ns units, which is what
// every timestamp field in the IOCTL contract carries.
static __inline LONGLONG KeQueryTimeStamp(VOID) {
  LARGE_INTEGER now;
  KeQuerySystemTimePrecise(&now);
  return now.QuadPart;
}

typedef struct _ONI_STATE {
  PDRIVER_OBJECT DriverObject;
  PDEVICE_OBJECT DeviceObject;
  ONI_RING* Ring;
  volatile LONG EnabledFlags;
  volatile LONG ProcessEvents;
  volatile LONG ThreadEvents;
  volatile LONG ImageEvents;
  volatile LONG HandleEvents;
  volatile LONG BlockedHandles;
  LONGLONG StartedAt;
  PVOID ObRegistration;
  BOOLEAN ProcessNotifyRegistered;
  BOOLEAN ThreadNotifyRegistered;
  BOOLEAN ImageNotifyRegistered;
  BOOLEAN ObRegistered;
} ONI_STATE, *PONI_STATE;

extern ONI_STATE g_Oni;

// ring.c
NTSTATUS OniRingCreate(ONI_RING** out);
VOID OniRingDestroy(ONI_RING* ring);
VOID OniRingPush(ONI_RING* ring, const ONI_EVENT* event);
ULONG OniRingSnapshot(ONI_RING* ring, ONI_EVENT* destination, ULONG capacity,
                      ULONGLONG after_sequence, ULONGLONG* next_sequence);

// callbacks.c
NTSTATUS OniRegisterCallbacks(PONI_STATE state);
VOID OniUnregisterCallbacks(PONI_STATE state);

// query.c
VOID OniQueryAudit(PONI_AUDIT audit);
NTSTATUS OniEnumerateModules(ONI_MODULE_LIST** list, ULONG* bytes);

// ioctl.c
NTSTATUS OniDispatchCreate(PDEVICE_OBJECT device, PIRP irp);
NTSTATUS OniDispatchClose(PDEVICE_OBJECT device, PIRP irp);
NTSTATUS OniDispatchDeviceControl(PDEVICE_OBJECT device, PIRP irp);
