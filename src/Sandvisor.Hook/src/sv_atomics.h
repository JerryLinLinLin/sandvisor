#ifndef SANDVISOR_HOOK_SRC_SV_ATOMICS_H_
#define SANDVISOR_HOOK_SRC_SV_ATOMICS_H_

#include <stdint.h>

#include <windows.h>

#include <emmintrin.h>
#include <intrin.h>
#include <sal.h>

// Verified zero-CRT MSVC C17 atomic primitives for both x64 and x86 (WoW64).
// On x86 (_M_IX86), ReadAcquire64/WriteRelease64 tear across two 32-bit movs,
// so 64-bit loads/stores use interlocked CMPXCHG8B helpers instead.

static inline int32_t SvAtomicLoad32(_In_ volatile const int32_t* ptr) {
  return (int32_t)ReadAcquire((volatile const LONG*)ptr);
}

static inline uint32_t SvAtomicLoadU32(_In_ volatile const uint32_t* ptr) {
  return (uint32_t)ReadAcquire((volatile const LONG*)ptr);
}

static inline void SvAtomicStore32(_Inout_ volatile int32_t* ptr, _In_ int32_t value) {
  WriteRelease((volatile LONG*)ptr, (LONG)value);
}

static inline void SvAtomicStoreU32(_Inout_ volatile uint32_t* ptr, _In_ uint32_t value) {
  WriteRelease((volatile LONG*)ptr, (LONG)value);
}

static inline int32_t SvAtomicExchange32(_Inout_ volatile int32_t* ptr, _In_ int32_t value) {
  return (int32_t)_InterlockedExchange((volatile LONG*)ptr, (LONG)value);
}

static inline uint32_t SvAtomicExchangeU32(_Inout_ volatile uint32_t* ptr, _In_ uint32_t value) {
  return (uint32_t)_InterlockedExchange((volatile LONG*)ptr, (LONG)value);
}

static inline uint8_t SvAtomicCompareExchangeU8(_Inout_ volatile uint8_t* ptr, _In_ uint8_t desired,
                                                _In_ uint8_t expected) {
  return (uint8_t)_InterlockedCompareExchange8((volatile char*)ptr, (char)desired, (char)expected);
}

static inline uint16_t SvAtomicCompareExchangeU16(_Inout_ volatile uint16_t* ptr,
                                                  _In_ uint16_t desired, _In_ uint16_t expected) {
  return (uint16_t)_InterlockedCompareExchange16((volatile short*)ptr, (short)desired,
                                                 (short)expected);
}

static inline uint32_t SvAtomicCompareExchangeU32(_Inout_ volatile uint32_t* ptr,
                                                  _In_ uint32_t desired, _In_ uint32_t expected) {
  return (uint32_t)_InterlockedCompareExchange((volatile LONG*)ptr, (LONG)desired, (LONG)expected);
}

static inline uint32_t SvAtomicIncrementU32(_Inout_ volatile uint32_t* ptr) {
  return (uint32_t)_InterlockedIncrement((volatile LONG*)ptr);
}

static inline uint32_t SvAtomicDecrementU32(_Inout_ volatile uint32_t* ptr) {
  return (uint32_t)_InterlockedDecrement((volatile LONG*)ptr);
}

static inline uint32_t SvAtomicAddU32(_Inout_ volatile uint32_t* ptr, _In_ uint32_t delta) {
  return (uint32_t)_InterlockedExchangeAdd((volatile LONG*)ptr, (LONG)delta) + delta;
}

static inline int64_t SvAtomicLoad64(_In_ volatile const int64_t* ptr) {
#if defined(_M_AMD64)
  return ReadAcquire64((volatile const LONG64*)ptr);
#else
  // On x86 (_M_IX86), lock cmpxchg8b performs a write cycle and faults on PAGE_READONLY
  // mappings (such as ControlPage->read_cursor). Use an 8-byte-aligned SSE2 movq read
  // (guaranteed atomic on Pentium+ per Intel SDM Vol. 3A 8.1.1) plus an acquire fence.
  const __m128i v = _mm_loadl_epi64((const __m128i*)(const void*)ptr);
  const uint32_t lo = (uint32_t)_mm_cvtsi128_si32(v);
  const uint32_t hi = (uint32_t)_mm_cvtsi128_si32(_mm_srli_si128(v, 4));
  MemoryBarrier();
  return (int64_t)(((uint64_t)hi << 32) | (uint64_t)lo);
#endif
}

static inline uint64_t SvAtomicLoadU64(_In_ volatile const uint64_t* ptr) {
  return (uint64_t)SvAtomicLoad64((volatile const int64_t*)ptr);
}

static inline void SvAtomicStore64(_Inout_ volatile int64_t* ptr, _In_ int64_t value) {
#if defined(_M_AMD64)
  WriteRelease64((volatile LONG64*)ptr, value);
#else
  (void)InterlockedExchange64((volatile LONG64*)ptr, value);
#endif
}

static inline void SvAtomicStoreU64(_Inout_ volatile uint64_t* ptr, _In_ uint64_t value) {
  SvAtomicStore64((volatile int64_t*)ptr, (int64_t)value);
}

static inline uint64_t SvAtomicCompareExchangeU64(_Inout_ volatile uint64_t* ptr,
                                                  _In_ uint64_t desired, _In_ uint64_t expected) {
  return (uint64_t)_InterlockedCompareExchange64((volatile LONG64*)ptr, (LONG64)desired,
                                                 (LONG64)expected);
}

static inline uint64_t SvAtomicExchangeU64(_Inout_ volatile uint64_t* ptr, _In_ uint64_t value) {
  return (uint64_t)InterlockedExchange64((volatile LONG64*)ptr, (LONG64)value);
}

#if defined(_M_AMD64)
static inline bool SvAtomicCompareExchange128(_Inout_ volatile int64_t* ptr_16b_aligned,
                                              _In_ int64_t desired_high, _In_ int64_t desired_low,
                                              _Inout_updates_(2) int64_t expected_low_high[2]) {
  return _InterlockedCompareExchange128((volatile LONG64*)ptr_16b_aligned, desired_high,
                                        desired_low, (LONG64*)expected_low_high) != 0;
}
#endif

static inline uint64_t SvAtomicIncrementU64(_Inout_ volatile uint64_t* ptr) {
  return (uint64_t)InterlockedIncrement64((volatile LONG64*)ptr);
}

static inline void* SvAtomicLoadPtr(_In_ void* const volatile* ptr) {
#if defined(_M_AMD64)
  return (void*)(uintptr_t)ReadAcquire64((volatile const LONG64*)ptr);
#else
  return (void*)(uintptr_t)ReadAcquire((volatile const LONG*)ptr);
#endif
}

static inline void SvAtomicStorePtr(_Out_ void* volatile* ptr, _In_opt_ void* value) {
#if defined(_M_AMD64)
  WriteRelease64((volatile LONG64*)ptr, (LONG64)(uintptr_t)value);
#else
  WriteRelease((volatile LONG*)ptr, (LONG)(uintptr_t)value);
#endif
}

static inline void* SvAtomicExchangePtr(_Inout_ void* volatile* ptr, _In_opt_ void* value) {
#if defined(_M_AMD64)
  return (void*)(uintptr_t)_InterlockedExchange64((volatile LONG64*)ptr,
                                                  (LONG64)(uintptr_t)value);
#else
  return (void*)(uintptr_t)_InterlockedExchange((volatile LONG*)ptr, (LONG)(uintptr_t)value);
#endif
}

static inline void* SvAtomicCompareExchangePtr(_Inout_ void* volatile* ptr, _In_opt_ void* desired,
                                               _In_opt_ void* expected) {
#if defined(_M_AMD64)
  return (void*)(uintptr_t)_InterlockedCompareExchange64(
      (volatile LONG64*)ptr, (LONG64)(uintptr_t)desired, (LONG64)(uintptr_t)expected);
#else
  return (void*)(uintptr_t)_InterlockedCompareExchange(
      (volatile LONG*)ptr, (LONG)(uintptr_t)desired, (LONG)(uintptr_t)expected);
#endif
}

static inline void SvAtomicMemoryBarrier(void) {
  MemoryBarrier();
}

static inline void SvCpuRelax(void) {
  _mm_pause();
}

#endif  // SANDVISOR_HOOK_SRC_SV_ATOMICS_H_
