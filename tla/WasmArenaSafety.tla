--------------------------- MODULE WasmArenaSafety ---------------------------
\* Formal model of Tektite's full-stack browser WASM linear memory & event-scoped
\* arena allocator.
\*
\* Code mapping:
\*   - EnterCallback / ExitCallbackReset -> dom_core.rs::dom_boot_js::run()
\*       calling `__tk_arena_mark()` on entry and `__tk_arena_reset(m)` in finally
\*   - AllocTransient    -> wasm_emit.rs::__tk_alloc (bumps global 0 `$heap`)
\*   - PersistStr        -> wasm_emit.rs::dom_str_set (copies bytes into disjoint
\*       `PERSIST_STR_BASE + slot * 2048` when CopyPersistToDisjoint = TRUE)
\*   - TryBogusReset     -> wasm_emit.rs::__tk_arena_reset guard
\*       (`mark >= heap_base && mark <= $heap`)
\*   - OverwriteTransient-> subsequent callback reusing reset transient heap
\*
\* Run:
\*   everystate tla/WasmArenaSafety.tla
\*   everystate -config tla/WasmArenaSafetyBrokenResetPersist.cfg tla/WasmArenaSafety.tla

EXTENDS Integers, Sequences

CONSTANTS
    MaxDepth,              \* Maximum nested callback depth (e.g. 2)
    HeapBase,              \* Start of transient arena (strictly above PersistRegion)
    MaxHeap,               \* Hard upper bound of transient arena
    PersistRegion,         \* Address representing disjoint PERSIST_STR_BASE region (< HeapBase)
    CopyPersistToDisjoint  \* TRUE in hardened wasm_emit.rs; FALSE in mutation kill

ASSUME PersistRegion < HeapBase /\ HeapBase < MaxHeap /\ MaxDepth >= 1

VARIABLES
    depth,            \* Current nested JS->WASM callback depth (0..MaxDepth)
    marks,            \* Stack of saved arena watermarks (Seq of HeapBase..MaxHeap)
    heap,             \* Current `$heap` watermark (HeapBase..MaxHeap)
    persistPtr,       \* 0 = empty, PersistRegion = safe copy, >= HeapBase = transient ptr
    persistCorrupted  \* TRUE if a transient allocation overwrote live persistPtr

vars == <<depth, marks, heap, persistPtr, persistCorrupted>>

TypeOK ==
    /\ depth \in 0..MaxDepth
    /\ Len(marks) = depth
    /\ \A i \in 1..Len(marks): marks[i] \in HeapBase..MaxHeap
    /\ heap \in HeapBase..MaxHeap
    /\ persistPtr \in ({0, PersistRegion} \cup (HeapBase..MaxHeap))
    /\ persistCorrupted \in BOOLEAN

Init ==
    /\ depth = 0
    /\ marks = <<>>
    /\ heap = HeapBase
    /\ persistPtr = 0
    /\ persistCorrupted = FALSE

\* dom_boot_js::run(): save current `$heap` watermark before entering WASM export
EnterCallback ==
    /\ depth < MaxDepth
    /\ depth' = depth + 1
    /\ marks' = Append(marks, heap)
    /\ UNCHANGED <<heap, persistPtr, persistCorrupted>>

\* wasm_emit.rs::__tk_alloc(): allocate transient string/f-string inside active callback
AllocTransient ==
    /\ depth > 0
    /\ heap < MaxHeap
    /\ LET newPtr == heap IN
       /\ heap' = heap + 1
       \* If a live persistent handle pointed at or above newPtr (possible only when
       \* CopyPersistToDisjoint = FALSE), reusing this transient address corrupts it!
       /\ persistCorrupted' =
            (persistCorrupted \/ (persistPtr >= HeapBase /\ persistPtr = newPtr))
    /\ UNCHANGED <<depth, marks, persistPtr>>

\* wasm_emit.rs::dom_str_set(0, transient_str): persist a transient string from current frame
PersistStr ==
    /\ depth > 0
    /\ heap > HeapBase
    /\ LET srcPtr == heap - 1 IN
       persistPtr' = IF CopyPersistToDisjoint THEN PersistRegion ELSE srcPtr
    /\ UNCHANGED <<depth, marks, heap, persistCorrupted>>

\* dom_boot_js::run() finally -> wasm_emit.rs::__tk_arena_reset(marks[depth])
ExitCallbackReset ==
    /\ depth > 0
    /\ LET saved == marks[depth] IN
       /\ saved >= HeapBase /\ saved <= heap
       /\ heap' = saved
       /\ depth' = depth - 1
       /\ marks' = SubSeq(marks, 1, depth - 1)
    /\ UNCHANGED <<persistPtr, persistCorrupted>>

\* Adversarial/buggy caller invoking __tk_arena_reset(below_base): guard MUST ignore it
TryBogusReset ==
    /\ LET badMark == PersistRegion IN
       \* Guard in wasm_emit.rs: only apply if badMark >= HeapBase /\ badMark <= heap
       heap' = IF (badMark >= HeapBase /\ badMark <= heap) THEN badMark ELSE heap
    /\ UNCHANGED <<depth, marks, persistPtr, persistCorrupted>>

Next ==
    \/ EnterCallback
    \/ AllocTransient
    \/ PersistStr
    \/ ExitCallbackReset
    \/ TryBogusReset

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

\* `$heap` never drops below `HeapBase` into static `.rodata` or persistent state slots.
HeapAlwaysAboveBase == heap >= HeapBase

\* Persistent string slots NEVER point into the transient heap when CopyPersistToDisjoint = TRUE.
DisjointPersistRegion == persistPtr = 0 \/ persistPtr < HeapBase

\* Resetting and reusing the transient arena NEVER corrupts a live persistent string.
PersistNeverCorrupted == ~persistCorrupted

\* At quiescence (between browser events), transient heap returns to exact HeapBase (zero leak).
ZeroLeakAtQuiescence == (depth = 0) => (heap = HeapBase)

\* Saved frame marks form a non-decreasing stack bounded by current `heap`.
MarksMonotonic ==
    /\ \A i \in 1..Len(marks): marks[i] <= heap
    /\ \A i \in 1..(Len(marks) - 1): marks[i] <= marks[i + 1]

=============================================================================
