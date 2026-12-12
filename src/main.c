// ─────────────────────────────────────────────────────────────
// oni — WDM telemetry driver
//
//   sc create oni type= kernel binPath= C:\path\oni.sys
//   sc start oni
//   onictl stats
//
// Read-only by construction: every callback observes and records. Nothing here
// strips access, blocks a load, or terminates a process. The one place it holds
// a privilege it could abuse — object callbacks — it deliberately leaves
// DesiredAccess untouched.
// ─────────────────────────────────────────────────────────────
#include "oni.h"

ONI_STATE g_Oni;

static VOID driverUnload(PDRIVER_OBJECT driver) {
  OniUnregisterCallbacks(&g_Oni);

  UNICODE_STRING symlink;
  RtlInitUnicodeString(&symlink, ONI_SYMLINK_NAME);
  IoDeleteSymbolicLink(&symlink);

  if (g_Oni.DeviceObject != NULL) {
    IoDeleteDevice(g_Oni.DeviceObject);
    g_Oni.DeviceObject = NULL;
  }

  if (g_Oni.Ring != NULL) {
    OniRingDestroy(g_Oni.Ring);
    g_Oni.Ring = NULL;
  }

  DbgPrint("oni: unloaded\n");
  UNREFERENCED_PARAMETER(driver);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry_path) {
  UNREFERENCED_PARAMETER(registry_path);

  RtlZeroMemory(&g_Oni, sizeof(g_Oni));
  g_Oni.DriverObject = driver;
  g_Oni.StartedAt = (LONGLONG)KeQueryTimeStamp();
  g_Oni.EnabledFlags = ONI_FLAG_ALL;

  NTSTATUS status = OniRingCreate(&g_Oni.Ring);
  if (!NT_SUCCESS(status)) {
    DbgPrint("oni: ring allocation failed 0x%08X\n", status);
    return status;
  }

  UNICODE_STRING device_name;
  RtlInitUnicodeString(&device_name, ONI_DEVICE_NAME);

  status = IoCreateDevice(driver, 0, &device_name, FILE_DEVICE_UNKNOWN,
                          FILE_DEVICE_SECURE_OPEN, FALSE, &g_Oni.DeviceObject);
  if (!NT_SUCCESS(status)) {
    DbgPrint("oni: IoCreateDevice failed 0x%08X\n", status);
    OniRingDestroy(g_Oni.Ring);
    g_Oni.Ring = NULL;
    return status;
  }

  g_Oni.DeviceObject->Flags |= DO_BUFFERED_IO;

  UNICODE_STRING symlink;
  RtlInitUnicodeString(&symlink, ONI_SYMLINK_NAME);
  status = IoCreateSymbolicLink(&symlink, &device_name);
  if (!NT_SUCCESS(status)) {
    DbgPrint("oni: IoCreateSymbolicLink failed 0x%08X\n", status);
    IoDeleteDevice(g_Oni.DeviceObject);
    g_Oni.DeviceObject = NULL;
    OniRingDestroy(g_Oni.Ring);
    g_Oni.Ring = NULL;
    return status;
  }

  driver->MajorFunction[IRP_MJ_CREATE] = OniDispatchCreate;
  driver->MajorFunction[IRP_MJ_CLOSE] = OniDispatchClose;
  driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = OniDispatchDeviceControl;
  driver->DriverUnload = driverUnload;

  status = OniRegisterCallbacks(&g_Oni);
  if (!NT_SUCCESS(status)) {
    DbgPrint("oni: callback registration failed 0x%08X\n", status);
    driverUnload(driver);
    return status;
  }

  DbgPrint("oni: loaded, version 0x%08X, object callbacks %s\n", ONI_VERSION,
           g_Oni.ObRegistered ? "active" : "unavailable (signature)");
  return STATUS_SUCCESS;
}
