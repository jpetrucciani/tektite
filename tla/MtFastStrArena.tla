---- MODULE MtFastStrArena ----
EXTENDS Naturals, Sequences, FiniteSets

\* Formal model of Tektite's C11 `0x7E` fast string arena with heap-backed
\* `> 4096 B` large string views (`TkFcstrLargeNode`), nested `str_arena_mark` /
\* `str_arena_reset`, and `atexit` cleanup (`crates/tektite-codegen-clif/src/c_runtime/full_str_fast.h`).
\*
\* Promises checked:
\*   1. NoDoubleFree: no heap-backed large string node is ever freed twice.
\*   2. NoLeakOnReset: `str_arena_reset(m)` immediately reclaims every large node
\*      allocated since mark `m` (preventing unbounded memory growth in server loops).
\*   3. ExactCleanupAtExit: after `atexit` cleanup, every allocated node has been freed.

CONSTANTS
    MaxNodes,             \* e.g. 3
    ReclaimLargeOnReset,  \* TRUE = pop & free nodes after mark; FALSE = leak bug
    UpdateHeadOnFree      \* TRUE = advance large_head on free; FALSE = double-free bug

VARIABLES
    nextId,               \* 1..(MaxNodes + 1)
    largeStack,           \* Seq of node ids currently linked from `tk_fcstr_large_head`
    marks,                \* Seq of saved `Len(largeStack)` marks
    allocated,            \* Set of all allocated node ids
    freed,                \* Set of all freed node ids
    doubleFreed,          \* TRUE if any node was freed twice
    leakedOnReset,        \* TRUE if a reset left post-mark nodes unfreed
    exited                \* TRUE once `tk_fcstr_cleanup` has run

vars == <<nextId, largeStack, marks, allocated, freed, doubleFreed, leakedOnReset, exited>>

TypeOK ==
    /\ nextId \in 1..(MaxNodes + 1)
    /\ allocated \subseteq (1..MaxNodes)
    /\ freed \subseteq (1..MaxNodes)
    /\ doubleFreed \in BOOLEAN
    /\ leakedOnReset \in BOOLEAN
    /\ exited \in BOOLEAN

Init ==
    /\ nextId = 1
    /\ largeStack = <<>>
    /\ marks = <<>>
    /\ allocated = {}
    /\ freed = {}
    /\ doubleFreed = FALSE
    /\ leakedOnReset = FALSE
    /\ exited = FALSE

AllocLarge ==
    /\ ~exited
    /\ nextId <= MaxNodes
    /\ nextId' = nextId + 1
    /\ largeStack' = Append(largeStack, nextId)
    /\ allocated' = allocated \cup {nextId}
    /\ UNCHANGED <<marks, freed, doubleFreed, leakedOnReset, exited>>

ArenaMark ==
    /\ ~exited
    /\ Len(marks) < 2
    /\ marks' = Append(marks, Len(largeStack))
    /\ UNCHANGED <<nextId, largeStack, allocated, freed, doubleFreed, leakedOnReset, exited>>

ArenaReset ==
    /\ ~exited
    /\ Len(marks) > 0
    /\ LET m == marks[Len(marks)]
           popped == { largeStack[i] : i \in (m + 1)..Len(largeStack) }
       IN /\ marks' = SubSeq(marks, 1, Len(marks) - 1)
          /\ IF ReclaimLargeOnReset
             THEN /\ doubleFreed' = (doubleFreed \/ (popped \cap freed # {}))
                  /\ freed' = freed \cup popped
                  /\ largeStack' = IF UpdateHeadOnFree THEN SubSeq(largeStack, 1, m) ELSE largeStack
                  /\ leakedOnReset' = leakedOnReset
             ELSE /\ leakedOnReset' = (leakedOnReset \/ (popped # {}))
                  /\ UNCHANGED <<largeStack, freed, doubleFreed>>
          /\ UNCHANGED <<nextId, allocated, exited>>

\* Models repeated `str_arena_reset(m)` on the SAME mark inside a loop (keeping mark valid).
ArenaResetRepeat ==
    /\ ~exited
    /\ Len(marks) > 0
    /\ LET m == marks[Len(marks)]
           popped == { largeStack[i] : i \in (m + 1)..Len(largeStack) }
       IN /\ popped # {}
          /\ IF ReclaimLargeOnReset
             THEN /\ doubleFreed' = (doubleFreed \/ (popped \cap freed # {}))
                  /\ freed' = freed \cup popped
                  /\ largeStack' = IF UpdateHeadOnFree THEN SubSeq(largeStack, 1, m) ELSE largeStack
                  /\ leakedOnReset' = leakedOnReset
             ELSE /\ leakedOnReset' = TRUE
                  /\ UNCHANGED <<largeStack, freed, doubleFreed>>
          /\ UNCHANGED <<nextId, marks, allocated, exited>>

AtExitCleanup ==
    /\ ~exited
    /\ LET rem == { largeStack[i] : i \in 1..Len(largeStack) }
       IN /\ doubleFreed' = (doubleFreed \/ (rem \cap freed # {}))
          /\ freed' = freed \cup rem
          /\ largeStack' = <<>>
          /\ exited' = TRUE
          /\ UNCHANGED <<nextId, marks, allocated, leakedOnReset>>

Done ==
    /\ exited
    /\ UNCHANGED vars

Next ==
    \/ AllocLarge
    \/ ArenaMark
    \/ ArenaReset
    \/ ArenaResetRepeat
    \/ AtExitCleanup
    \/ Done

Spec == Init /\ [][Next]_vars

NoDoubleFree == ~doubleFreed
NoLeakOnReset == ~leakedOnReset
ExactCleanupAtExit == exited => (freed = allocated)
====
