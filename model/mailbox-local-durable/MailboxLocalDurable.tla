------------------------ MODULE MailboxLocalDurable ------------------------
EXTENDS Naturals

CONSTANT Fault
ASSUME Fault \in {"none", "early-receipt", "fresh-receipt"}

\* One destination, one message ID, and identical sealed bytes on both attempts.
\* An attempt number stands for that attempt's observation time. A receipt body
\* made with a new time is not the same receipt, even if all other fields match.
Attempts == 1..2
NoReply == 0
Refused == 3
VARIABLES phase, attempt, authorized, committedReceipt, reply
vars == <<phase, attempt, authorized, committedReceipt, reply>>

Init ==
    /\ phase = "idle"
    /\ attempt = 0
    /\ authorized = FALSE
    /\ committedReceipt = 0
    /\ reply = NoReply

Start ==
    /\ phase \in {"idle", "replied"}
    /\ attempt < 2
    /\ phase' = "pending"
    /\ attempt' = attempt + 1
    /\ authorized' \in BOOLEAN
    /\ reply' = NoReply
    /\ UNCHANGED committedReceipt

\* Destination commits the envelope, dedup identity, delivery state and
\* original receipt body together at this abstraction boundary.
Commit ==
    /\ phase = "pending"
    /\ authorized
    /\ committedReceipt = 0
    /\ committedReceipt' = attempt
    /\ UNCHANGED <<phase, attempt, authorized, reply>>

Reply ==
    /\ phase = "pending"
    /\ (~authorized \/ committedReceipt # 0 \/ Fault = "early-receipt")
    /\ phase' = "replied"
    /\ reply' = IF ~authorized THEN Refused
                ELSE IF committedReceipt = 0 \/ Fault = "fresh-receipt"
                     THEN attempt ELSE committedReceipt
    /\ UNCHANGED <<attempt, authorized, committedReceipt>>

\* The process loses the in-flight operation. The committed journal and any
\* reply already emitted are unaffected. Restart alone does not send a reply.
Crash ==
    /\ phase # "down"
    /\ phase' = "down"
    /\ UNCHANGED <<attempt, authorized, committedReceipt, reply>>

Restart ==
    /\ phase = "down"
    /\ phase' = "idle"
    /\ UNCHANGED <<attempt, authorized, committedReceipt, reply>>

Next == Start \/ Commit \/ Reply \/ Crash \/ Restart
Spec == Init /\ [][Next]_vars

CommitBeforeAcceptance == (reply \in Attempts) => (committedReceipt # 0)

RetryPreservesReceipt ==
    (phase = "replied" /\ attempt = 2 /\ committedReceipt = 1 /\ authorized)
        => (reply = 1)

UnauthorizedDoesNotAccept == (reply \in Attempts) => authorized
=============================================================================
