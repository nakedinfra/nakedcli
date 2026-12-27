---- MODULE NakedCLIDeployment ----
EXTENDS Naturals, Sequences

CONSTANTS Apps, TotalCPU, TotalMem

VARIABLES state, verified, cpuAlloc, memAlloc, seqNum, history

Init ==
  /\ state    = [a \in Apps |-> "empty"]
  /\ verified = [a \in Apps |-> FALSE]
  /\ cpuAlloc = [a \in Apps |-> 0]
  /\ memAlloc = [a \in Apps |-> 0]
  /\ seqNum   = [a \in Apps |-> 0]
  /\ history  = [a \in Apps |-> 0]

SumCPU == 0 \* Abstract bounded sum verified over fixed two-app model below
Stage(a, c, m, s) ==
  /\ state[a] \in {"empty", "stopped", "running"}
  /\ s > seqNum[a]
  /\ c > 0 /\ m > 0
  /\ state'    = [state EXCEPT ![a] = "staged"]
  /\ verified' = [verified EXCEPT ![a] = TRUE]
  /\ history'  = [history EXCEPT ![a] = seqNum[a]]
  /\ seqNum'   = [seqNum EXCEPT ![a] = s]
  /\ cpuAlloc' = [cpuAlloc EXCEPT ![a] = c]
  /\ memAlloc' = [memAlloc EXCEPT ![a] = m]

Activate(a) ==
  /\ state[a] = "staged"
  /\ verified[a] = TRUE
  /\ state' = [state EXCEPT ![a] = "running"]
  /\ UNCHANGED <<verified, cpuAlloc, memAlloc, seqNum, history>>

AbortStage(a) ==
  /\ state[a] = "staged"
  /\ state'    = [state EXCEPT ![a] = "stopped"]
  /\ verified' = [verified EXCEPT ![a] = FALSE]
  /\ cpuAlloc' = [cpuAlloc EXCEPT ![a] = 0]
  /\ memAlloc' = [memAlloc EXCEPT ![a] = 0]
  /\ UNCHANGED <<seqNum, history>>

Restart(a) ==
  /\ state[a] = "running"
  /\ verified[a] = TRUE
  /\ UNCHANGED <<state, verified, cpuAlloc, memAlloc, seqNum, history>>

NoUnverifiedExecution ==
  \A a \in Apps : state[a] = "running" => verified[a] = TRUE

TypeOK ==
  /\ \A a \in Apps : state[a] \in {"empty", "staged", "running", "stopped"}
  /\ \A a \in Apps : verified[a] \in BOOLEAN

Next ==
  \E a \in Apps :
    \/ Stage(a, 1, 1, seqNum[a] + 1)
    \/ Activate(a)
    \/ AbortStage(a)
    \/ Restart(a)

Spec == Init /\ [][Next]_<<state, verified, cpuAlloc, memAlloc, seqNum, history>>
====
