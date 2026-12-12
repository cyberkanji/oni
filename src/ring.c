// ─────────────────────────────────────────────────────────────
// oni — fixed-size event ring
// ─────────────────────────────────────────────────────────────
#include "oni.h"

typedef struct _ONI_RING {
  KSPIN_LOCK Lock;
  ULONG Next;          // index the next event lands on
  LONGLONG Written;    // monotonic sequence, never wraps in practice
  ONI_EVENT Events[ONI_MAX_EVENTS];
} ONI_RING;

NTSTATUS OniRingCreate(ONI_RING** out) {
  if (out == NULL) return STATUS_INVALID_PARAMETER;
  *out = NULL;

  // the ring is 256 * ~160 bytes; non-paged is the safe home for something a
  // notify routine may touch at DISPATCH_LEVEL
  ONI_RING* ring = (ONI_RING*)ExAllocatePoolZero(NonPagedPoolNx, sizeof(ONI_RING), 'inoR');
  if (ring == NULL) return STATUS_INSUFFICIENT_RESOURCES;

  KeInitializeSpinLock(&ring->Lock);
  ring->Next = 0;
  ring->Written = 0;
  *out = ring;
  return STATUS_SUCCESS;
}

VOID OniRingDestroy(ONI_RING* ring) {
  if (ring == NULL) return;
  ExFreePoolWithTag(ring, 'inoR');
}

VOID OniRingPush(ONI_RING* ring, const ONI_EVENT* event) {
  if (ring == NULL || event == NULL) return;

  KIRQL irql;
  KeAcquireSpinLock(&ring->Lock, &irql);

  ONI_EVENT* slot = &ring->Events[ring->Next];
  *slot = *event;
  slot->Sequence = ++ring->Written;
  ring->Next = (ring->Next + 1) % ONI_MAX_EVENTS;

  KeReleaseSpinLock(&ring->Lock, irql);
}

// Copies up to `capacity` events newer than `after_sequence`, oldest first.
// Returns the number copied and stores the sequence the caller should pass back
// next time. A dropped count is not tracked separately: the sequence gap tells
// a reader exactly how much it missed.
ULONG OniRingSnapshot(ONI_RING* ring, ONI_EVENT* destination, ULONG capacity,
                      ULONGLONG after_sequence, ULONGLONG* next_sequence) {
  if (next_sequence != NULL) *next_sequence = after_sequence;
  if (ring == NULL || destination == NULL || capacity == 0) return 0;

  KIRQL irql;
  KeAcquireSpinLock(&ring->Lock, &irql);

  ULONG copied = 0;
  const LONGLONG oldest =
      (ring->Written > ONI_MAX_EVENTS) ? (ring->Written - ONI_MAX_EVENTS + 1) : 1;
  LONGLONG cursor = (after_sequence < (ULONGLONG)oldest) ? oldest
                                                         : (LONGLONG)after_sequence + 1;

  while (cursor <= ring->Written && copied < capacity) {
    const ULONG index = (ULONG)((cursor - 1) % ONI_MAX_EVENTS);
    destination[copied++] = ring->Events[index];
    ++cursor;
  }

  if (next_sequence != NULL) {
    *next_sequence = (copied > 0) ? destination[copied - 1].Sequence : after_sequence;
  }

  KeReleaseSpinLock(&ring->Lock, irql);
  return copied;
}
