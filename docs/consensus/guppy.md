```text
GUPPY FOR REPLICA p_i

SYSTEM
    LET P = {p_1, ..., p_n} contain a Byzantine set F with |F| <= f
    LET H(s) be the awake honest replicas at global time s
    REQUIRE |H(s)| > |F| at every time s; Byzantine replicas remain awake
    LET Delta bound message processing and propagation delay
    LET all replicas share a synchronized global clock and authenticated channels
    LET Q = ceil((n + f + 1) / 2), and lambda be the confirmation-depth parameter
    LET slots be q = 1, 2, ...; tau_q = 2 * Delta * (q - 1)
    LET honest replicas wake only at the beginning of odd slots
    LET messages delivered during sleep remain available on waking
    LET all messages be signed; BROADCAST includes the sender
    LET handlers run only while awake
    LET WAIT suspend only its handler and resume when its condition becomes true
    LET arrival_time(m) be its delivery time, retained while queued or suspended
    LET ready_time(m) be the time m and its dependencies finish verification
    LET slot entry run before any other handler on waking
    LET timed handlers execute atomically except for PROCESS_AVAILABLE
    LET deadline arrivals and enabled dependency completions be processed
        by PROCESS_AVAILABLE before that deadline's protocol actions
    LET a failed REQUIRE terminate only the current handler

BLOCKS, MESSAGES, AND NOTATION
    GENESIS is the common root, with slot(GENESIS) = 0
    B = <transactions, H(parent(B)), slot(B), rho, pi>_proposer
        where (rho, pi) = VRF_proposer(slot(B))
    PROPOSE = <PROPOSE, B, slot(B), E>_proposer
    VOTE = <VOTE, voting_slot, target_block>_voter
    READY = <READY, target_block_or_bottom, odd_slot>_sender
    LET A <= B mean A = B or A is an ancestor of B
    LET CHAIN(B) list GENESIS through B in ancestor-first order
    LET AUTHENTICATED(m) mean m is well-formed and signed by its claimed member
    LET PREVALID_BLOCK(B) mean B has a valid proposer signature, canonical hash,
        positive slot, parent reference, and VRF proof for its proposer and slot
    LET VALID_BLOCK(B) mean B = GENESIS OR
        (PREVALID_BLOCK(B) AND parent(B) is in Buffer
         AND slot(parent(B)) < slot(B) AND B is externally valid)
    LET VALID_VOTE(<VOTE, q, B>_j) mean the vote is authenticated,
        q >= 1, B is in Buffer, and slot(B) <= q
    LET repeated statements be counted once per authenticated sender

LOCAL STATE
    t <- 0; entered[q] <- false for every slot q
    T <- {GENESIS}; Buffer <- {GENESIS}
    V <- empty set; V_e <- empty set; R <- empty set
    canonical <- CHAIN(GENESIS); finalized <- {GENESIS}
    eligible[q] <- empty set for every slot q
    voted[q] <- false for every slot q
    forwarded blocks and votes <- empty sets

HELPERS
    WINNERS(q) = all blocks of slot q in Buffer with maximum VRF value,
        or the empty set if Buffer contains no block of slot q
    UNIQUE_WINNER(q) = B if WINNERS(q) = {B}, otherwise bottom
    CERTIFIED(q, B) IFF V contains VOTEs <VOTE, q, B>
        from at least Q distinct replicas

    PROCEDURE PROCESS_AVAILABLE(a)
        PROCESS every unprocessed message available to p_i by time a through its reception handler,
            including messages queued during sleep
        REPEAT
            RESUME every pending reception handler with satisfied dependencies
        UNTIL no reception handler enabled by those messages remains unprocessed
    END PROCEDURE

    PROCEDURE ADD_VOTES(S)
        V <- V union S
        FOR every vote <VOTE, q, B> in S DO
            T <- T union CHAIN(B)
        END FOR
        CHECK_EVEN_FINALIZATION()
    END PROCEDURE

    FUNCTION FORK_CHOICE(q)
        U <- votes of slot q in V whose targets are in T
        DISCARD from U all votes of a sender with different targets in slot q
        weight(X) <- number of distinct senders in U voting for X or its descendants
        head <- GENESIS
        WHILE head has a child C in T with weight(C) > 0 DO
            head <- a child of head with maximum weight
            BREAK equal-weight ties by a fixed common order on block identifiers
        END WHILE
        canonical <- CHAIN(head)
        FOR B in canonical in ancestor-first order DO
            IF slot(B) <= t - lambda AND B not in finalized THEN
                FINALIZE(B); finalized <- finalized union {B}
            END IF
        END FOR
        RETURN head
    END FUNCTION

    PROCEDURE FINALIZE_CHAIN(B)
        FOR X in CHAIN(B) in ancestor-first order DO
            IF X not in finalized THEN
                FINALIZE(X); finalized <- finalized union {X}
            END IF
        END FOR
    END PROCEDURE

    PROCEDURE CHECK_EVEN_FINALIZATION()
        IF t is even THEN
            FOR every B with slot(B) = t AND CERTIFIED(t, B) DO
                FINALIZE_CHAIN(B)
            END FOR
        END IF
    END PROCEDURE

SLOT ENTRY
    UPON time tau_q while awake, including waking at tau_q for odd q, DO
        REQUIRE NOT entered[q]
        IF p_i wakes at tau_q THEN
            t <- q
        ELSE
            t <- q - 1
        END IF
        e <- 2 * floor(t / 2)
        V_e <- {v in V_e : voting_slot(v) = e}
        PROCESS_AVAILABLE(tau_q)
        t <- q; entered[q] <- true

        IF t is even THEN
            ADD_VOTES(V_e)
            head <- FORK_CHOICE(t - 2)
            previous <- UNIQUE_WINNER(t - 1)
            IF previous != bottom AND head <= previous THEN
                parent <- previous
            ELSE
                parent <- head
            END IF
            (rho, pi) <- VRF_i(t)
            CREATE signed valid block B extending parent with slot t and proof (rho, pi)
            BROADCAST <PROPOSE, B, t, V_e>_i
            V_e <- empty set

            IF previous != bottom AND CERTIFIED(t - 1, previous) THEN
                BROADCAST <READY, previous, t - 1>_i
            ELSE
                BROADCAST <READY, bottom, t - 1>_i
            END IF
        ELSE
            B <- UNIQUE_WINNER(t - 2)
            S <- {j : <READY, *, t - 2>_j is in R}
            S_B <- {j : <READY, B, t - 2>_j is in R}
            IF B != bottom AND |S_B| > |S| / 2 THEN
                FINALIZE_CHAIN(B)
            END IF

            head <- FORK_CHOICE(t - 1)
            (rho, pi) <- VRF_i(t)
            CREATE signed valid block B extending head with slot t and proof (rho, pi)
            BROADCAST <PROPOSE, B, t, empty set>_i
        END IF
    END UPON

BLOCK AND PROPOSAL RECEPTION
    UPON receiving a block B within any message DO
        REQUIRE PREVALID_BLOCK(B)
        WAIT until parent(B) is in Buffer
        REQUIRE VALID_BLOCK(B)
        Buffer <- Buffer union {B}
        FORWARD B to the other replicas once
    END UPON

    UPON receiving a proposal m = <PROPOSE, B, q, E>_j DO
        REQUIRE AUTHENTICATED(m) AND q >= 1
        REQUIRE tau_q <= arrival_time(m) <= tau_q + Delta
        REQUIRE proposer(B) = j AND slot(B) = q
        REQUIRE (q is odd AND E is empty)
            OR (q is even AND every vote in E is authenticated and has voting slot q - 2)
        WAIT until B and every vote target in E are in Buffer
        REQUIRE every vote in E satisfies VALID_VOTE
        IF ready_time(m) <= tau_q + Delta THEN
            eligible[q] <- eligible[q] union {m}
        END IF
    END UPON

VOTING
    UPON time tau_q + Delta while awake DO
        REQUIRE entered[q] AND t = q AND NOT voted[q]
        PROCESS_AVAILABLE(tau_q + Delta)
        C <- {m in eligible[t] : block(m) is in WINNERS(t)}
        IF C is empty THEN
            RETURN
        END IF
        SELECT one m = <PROPOSE, B, t, E> from C
            using a fixed common order on canonical proposal encodings

        IF t is even THEN
            ADD_VOTES(E)
            previous <- UNIQUE_WINNER(t - 1)
            IF previous != bottom AND CERTIFIED(t - 1, previous) THEN
                head <- FORK_CHOICE(t - 1)
            ELSE
                head <- FORK_CHOICE(t - 2)
            END IF
        ELSE
            head <- FORK_CHOICE(t - 1)
            IF slot(head) != t - 1 OR NOT CERTIFIED(t - 1, head) THEN
                RETURN
            END IF
        END IF

        IF UNIQUE_WINNER(t) = B AND head <= B THEN
            target <- B
        ELSE
            target <- head
        END IF
        voted[t] <- true
        BROADCAST <VOTE, t, target>_i
    END UPON

VOTE RECEPTION
    UPON receiving a vote v = <VOTE, q, B>_j DO
        REQUIRE AUTHENTICATED(v) AND q >= 1
        WAIT until B is in Buffer
        REQUIRE VALID_VOTE(v)
        FORWARD v to the other replicas once
        IF q = t OR (q = t - 1 AND ready_time(v) <= tau_t + Delta) THEN
            ADD_VOTES({v})
        END IF
        latest_even <- t if t is even, otherwise t - 1
        IF q = latest_even THEN
            V_e <- V_e union {v}
        END IF
    END UPON

READY RECEPTION
    UPON receiving m = <READY, X, q>_j DO
        REQUIRE AUTHENTICATED(m) AND q >= 1 AND q is odd
        REQUIRE X = bottom OR (PREVALID_BLOCK(X) AND slot(X) = q)
        R <- R union {m}
    END UPON
```
