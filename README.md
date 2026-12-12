# oni

A read-only Windows kernel telemetry driver, plus a user-mode client for it.

`oni` registers all four kernel notification sources Windows gives a driver that
is not interested in blocking anything — process creation, thread creation,
image load and object-manager handle opens — and records them into a fixed
256-entry non-paged ring. A `METHOD_NEITHER` IOCTL hands the ring out to
user mode, which is the interesting part: the buffers are raw user addresses, so
the handler has to probe and bound them before it touches a byte.

```
C:\> sc create oni type= kernel binPath= C:\path\oni.sys
C:\> sc start oni
C:\> onictl stats

version     0x00010000
flags       0x0000000F process thread image handle
events      1284 (process 41, thread 902, image 63, handle 278)
blocked     0
```

## What it records

| source | API | signal |
|---|---|---|
| process | `PsSetCreateProcessNotifyRoutineEx` | pid, parent pid, image path, notify flags |
| thread | `PsSetCreateThreadNotifyRoutine` | pid, tid, create / exit |
| image | `PsSetLoadImageNotifyRoutine` | pid, image path, base, size |
| handle | `ObRegisterCallbacks` (process + thread) | requesting pid, target pid, desired access mask |

The handle source is the one that matters. Object callbacks are also the one
place a monitoring driver can silently break the machine — stripping bits out of
`DesiredAccess` in a pre-operation callback is exactly how several public
"anti-cheat" and "privacy" drivers have crashed or bricked Windows. `oni` reads
the mask and returns `OB_PREOP_SUCCESS` unchanged. Every time. That is a design
constraint, not an oversight.

## Build

Needs the **Windows Driver Kit** and MSVC. No Visual Studio project — one
script, one `link` line:

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```

produces:

```
oni.sys      22,016 bytes   WDM driver, subsystem NATIVE
onictl.exe  175,104 bytes   user-mode client
```

`build.ps1` locates the WDK itself (`km\ntddk.h` under `C:\Program Files (x86)\
Windows Kits\10\Include`), locates `vcvars64.bat`, picks the km import libraries
and links `/DRIVER /SUBSYSTEM:NATIVE /MACHINE:X64 /ENTRY:DriverEntry` against
`ntoskrnl.lib BufferOverflowK.lib`. Pass `-KitVersion 10.0.22621.0` to pin a
specific kit when more than one is installed.

Flags that are not optional:

- `/GS-` — a kernel driver with a `/GS` cookie fastfails on the first frame check
  unless the loader randomises the cookie, and the loader does not touch a file
  you loaded by hand.
- `/D_AMD64_` — `ntdef.h` refuses to guess an architecture and errors out with
  `#error "No Target Architecture"` without it.
- `/std:c11` for the driver, `/TP /std:c++17` for the client. `cl` treats `.c`
  as C, and the STL headers refuse a C compiler (`error STL1003`).

## The ABI header

`src/oni_abi.h` is included by both the driver and `onictl.exe`. It has no
kernel-only headers in it — just `CTL_CODE`, the IOCTL numbers, the event
structures and the packing. Both sides therefore agree on the layout by
construction rather than by copy-paste.

## IOCTLs

| code | function | method | payload |
|---|---|---|---|
| `0x0022A000` | `GET_STATS` | buffered | `ONI_STATS` out |
| `0x0022A004` | `GET_VERSION` | buffered | `ULONG` out |
| `0x0022A008` | `SET_FLAGS` | buffered | `ULONG` in |
| `0x0022A00C` | `CLEAR_EVENTS` | buffered | none |
| `0x0022A010` | `GET_AUDIT` | buffered | `ONI_AUDIT` out |
| `0x0022A014` | `GET_MODULES` | buffered | `ONI_MODULE_LIST` out |
| `0x0022A018` | `READ_EVENTS` | **neither** | `ONI_READ_REQUEST` in, `ONI_READ_REPLY` out |

`READ_EVENTS` is `METHOD_NEITHER` on purpose. `SystemBuffer` does not exist on
that path, so the handler works with `Type3InputBuffer` and `irp->UserBuffer`
directly — and that means a malicious or buggy caller can hand the driver any
address it likes. The handler:

```c
__try {
  ProbeForRead(input, sizeof(ONI_READ_REQUEST), sizeof(ULONG));
  RtlCopyMemory(&request, input, sizeof(ONI_READ_REQUEST));

  ProbeForWrite(output, output_length, sizeof(ULONG));

  ULONG capacity = (output_length - FIELD_OFFSET(ONI_READ_REPLY, Events))
                 / sizeof(ONI_EVENT);
  if (capacity > ONI_MAX_EVENTS) capacity = ONI_MAX_EVENTS;
  ...
} __except (EXCEPTION_EXECUTE_HANDLER) {
  return completeIrp(irp, GetExceptionCode(), 0);
}
```

Both probes happen before either buffer is written, the event count is derived
from the caller's length rather than trusting `MaxEvents`, and the count is
capped at the ring size. A kernel address passed as `UserBuffer` fails
`ProbeForWrite` and the request comes back `STATUS_ACCESS_VIOLATION` instead of
being an arbitrary kernel read.

## The ring

256 events, `NonPagedPoolNx`, guarded by a `KSPIN_LOCK`. Notify routines run
anywhere from `PASSIVE_LEVEL` to `DISPATCH_LEVEL`, so the push path allocates
nothing, waits on nothing and never calls `DbgPrint`. Events carry a monotonic
sequence number; a reader that falls behind sees the gap and knows exactly how
many it lost, which is why there is no separate "dropped" counter to keep
consistent.

## Client

```
onictl version
onictl stats
onictl audit                      VBS / HVCI / secure boot / test signing
onictl modules [--blocklisted]    loaded kernel modules
onictl events [--follow] [--count N]
onictl flags 0xF
onictl clear
```

Exit codes: `0` ok, `1` usage, `2` device open failed, `3` ioctl failed. With no
driver loaded the client exits 2 with the Win32 error, which is what you want in
a script.

## Audit block

`onictl audit` reports the policy state that decides whether a driver like this
can even load:

```
vbs           on
hvci          on
secure boot   on
test signing  off
modules       271
blocklisted   0
```

`TestSigningEnabled` is not a registry DWORD — the loader records it as a token
inside the REG_MULTI_SZ `SystemStartOptions` value, so `query.c` walks the
multi-string looking for an exact case-insensitive `TESTSIGNING`.

`BlocklistedModules` counts loaded kernel modules whose file name appears in a
short list of publicly documented BYOVD candidates (`gdrv.sys`, `iqvw64e.sys`,
`rtcore64.sys`, `msio64.sys`, …). It **reports**. It does not block. Blocking by
file name is defeated by renaming the file, and a telemetry driver that denies
loads turns into an attack surface of its own.

## Loading it

The driver is unsigned, so it will only load with **test signing** enabled or
with the machine in a state that accepts an unsigned kernel image. Do that on a
throwaway VM.

```powershell
bcdedit /set testsigning on
# reboot
sc create oni type= kernel binPath= C:\path\oni.sys
sc start oni
onictl stats
```

`ObRegisterCallbacks` additionally requires a valid signature under HVCI. On a
test-signed build `OniRegisterCallbacks` reports the failure and keeps the other
three sources live rather than failing the whole load — `onictl stats` will show
`handle` missing from the flag line, which is the correct outcome for the
environment.

## What it does not do

- **Does not block anything.** No access bits are stripped, no image load
  denied, no process terminated. Any of those would be one line in
  `callbacks.c` and all of them are deliberately absent.
- **Not a filter driver.** No minifilter, no altitude registration, no file
  system callbacks. `ONI_ALTITUDE` exists only for the object callback
  registration.
- **No ETW.** Events go into the ring and out through the IOCTL. Kernel ETW
  would need a manifest and a provider registration.
- **Ring size is compile-time.** 256 events. Change `ONI_MAX_EVENTS` and rebuild
  both sides; the reader sizes its buffer from the header.

## Layout

```
build.ps1           WDK + MSVC build, produces oni.sys and onictl.exe
src/oni_abi.h       shared ABI: IOCTLs, event structs, packing
src/oni.h           kernel-side state, prototypes, timestamp helper
src/main.c          DriverEntry, device creation, symlink, unload
src/ring.c          non-paged event ring
src/callbacks.c     all four notification sources
src/query.c         policy audit + module enumeration
src/ioctl.c         IRP dispatch, METHOD_NEITHER probe path
tools/onictl.c      user-mode client
```

## Licence

MIT — see `LICENSE`.
