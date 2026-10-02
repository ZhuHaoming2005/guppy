```text
GOLDFISH WITH OPTIMISTIC FAST CONFIRMATION FOR REPLICA p_i

SYSTEM
    LET P = {1, ..., n} identify a fixed, equally weighted committee
    LET F be a fixed Byzantine subset; Byzantine replicas remain awake
    LET H(s) be the awake honest replicas at global time s
    REQUIRE |F| / (|F| + |H(s)|) < 1/2 - epsilon at every time s
    LET Delta bound message processing and propagation delay
    LET replicas share a synchronized global clock and authenticated public keys
    LET lambda >= 1 be the confirmation-depth parameter, measured in slots
    LET k be the cryptographic security parameter, and 0 < epsilon < 1/2
    LET p_b, p_v in (0, 1] be the proposal and voting lottery probabilities
    LET L >= 1 be a declared analysis horizon in slots, polynomial in lambda
    LET n_min in {1, ..., n} be a model lower bound on awake participation
    REQUIRE |F| + |H(s)| >= n_min throughout the analysis horizon
    LET delta_sample = 2^(-lambda) be the committee-count failure budget over L slots
    REQUIRE (p_b = 1 AND p_v = 1)
        OR epsilon^2 * n_min * min(p_b, p_v) >= 3 * ln(6 * L / delta_sample)
    LET Q_fast = ceil(n * (3/4 + epsilon/2) * p_v)
    LET slots be q = 1, 2, ...; tau_q = 4 * Delta * (q - 1)
    LET t be the slot containing the current global time
    LET BROADCAST include the sender through local message reception
    LET sleep preserve local state and messages delivered during sleep
    LET timed handlers execute once at their deadlines, without replay on waking
    LET wake events execute before coincident timed handlers
    LET deadline arrivals be processed before the corresponding phase actions
    LET WAIT suspend only its reception handler
    LET a failed REQUIRE terminate only the current handler

BLOCKS, MESSAGES, AND NOTATION
    GENESIS is the common root, with slot(GENESIS) = height(GENESIS) = 0
    B = <BLOCK, proposer, q, rho_b, H(parent(B)), transactions>_proposer
    v = <VOTE, voter, q, rho_v, H(target(v))>_voter
    PIECE = <PIECE, x>, where x is a block or vote
    PROPOSE = <PROPOSE, U, B>_proposer(B)
    LET rho = (y, pi) be a VRF output and its proof
    LET signatures bind all displayed fields using their message tags
    LET A <= B mean A = B or A is an ancestor of B
    LET CHAIN(B) list GENESIS through B in ancestor-first order
    LET height(B) = height(parent(B)) + 1 for B != GENESIS
    LET slot(v) be its voting slot; slot(PROPOSE) = slot(B)
    LET slot(PIECE(x)) = slot(x)
    LET view(PROPOSE) = U and block(PROPOSE) = B
    LET a block-vote tree contain GENESIS, valid blocks and votes,
        every block's parent, and every vote's target
    LET CONTENT(M) contain all blocks and votes in M, unpacking pieces and proposals
    LET VALIDATION_BLOCKS contain verified blocks in T and Buffer
        without admitting buffered votes into T
    LET all ties use a fixed common order on canonical encodings

VALIDITY
    FUNCTION OPEN_i(tag, q)
        RETURN VRF_i(tag || q)
    END FUNCTION

    FUNCTION WINS(j, tag, q, rho, probability)
        RETURN j in P AND q >= 1
            AND VERIFY_VRF(j, tag || q, rho)
            AND rho.y <= probability * 2^k
    END FUNCTION

    VALID_BLOCK(B, S)
        IFF B = GENESIS OR
            (B has a valid signature by its claimed proposer
             AND WINS(proposer(B), BLOCK, slot(B), B.rho_b, p_b)
             AND parent(B) is resolved by its hash in S
             AND VALID_BLOCK(parent(B), S)
             AND slot(parent(B)) < slot(B)
             AND B is externally valid relative to its parent)

    VALID_VOTE(v, S)
        IFF v has a valid signature by its claimed voter
            AND WINS(voter(v), VOTE, slot(v), v.rho_v, p_v)
            AND target(v) is resolved by its hash in S
            AND VALID_BLOCK(target(v), S) AND slot(target(v)) <= slot(v)

    VALID_PROPOSAL(m = <PROPOSE, U, B>_j)
        IFF j = proposer(B) AND m has a valid signature by j
            AND U union {B} is a block-vote tree
            AND every block and vote verifies using references within U union {B}
            AND slot(x) < slot(B) for every x in U

LOCAL STATE
    mode <- AWAKE
    T <- {GENESIS}; Buffer <- empty set
    fast <- GENESIS; confirmed <- GENESIS
    relayed messages and pieces <- empty set

HELPERS
    FUNCTION MERGE(S, M)
        RETURN the largest block-vote tree contained in S union CONTENT(M)
    END FUNCTION

    FUNCTION SUPPORT(S, B, q)
        RETURN |{j : S contains a valid vote v with voter(v) = j,
                     slot(v) = q, and B <= target(v)}|
    END FUNCTION

    FUNCTION FORK_CHOICE(S, q)
        head <- GENESIS
        WHILE head has a child in S DO
            head <- a child C of head maximizing SUPPORT(S, C, q)
        END WHILE
        RETURN head
    END FUNCTION

    FUNCTION ADVANCE(A, B)
        REQUIRE A <= B OR B <= A
        RETURN B if A <= B, otherwise A
    END FUNCTION

    PROCEDURE PROCESS_AVAILABLE(a)
        PROCESS unprocessed messages delivered by time a through their reception handlers,
            including messages queued during sleep
        REPEAT
            RESUME pending reception handlers whose slot and validation dependencies are available
        UNTIL no reception handler enabled by those messages remains unprocessed
    END PROCEDURE

MESSAGE RECEPTION
    UPON receiving m = <PIECE, x> while mode != ASLEEP DO
        REQUIRE x has valid syntax, membership, signature, and lottery proof
        WAIT until slot(x) <= t
        WAIT until the parent or target of x is available in VALIDATION_BLOCKS
        REQUIRE x verifies against VALIDATION_BLOCKS
        Buffer <- Buffer union {m}
        FORWARD m once
    END UPON

    UPON receiving m = <PROPOSE, U, B>_j while mode != ASLEEP DO
        REQUIRE VALID_PROPOSAL(m)
        WAIT until slot(B) <= t
        Buffer <- Buffer union {m}
        FORWARD m once
        FOR x in U union {B} DO
            Buffer <- Buffer union {<PIECE, x>}
            FORWARD <PIECE, x> once
        END FOR
    END UPON

PROPOSE
    UPON time tau_q while mode = AWAKE DO
        PROCESS_AVAILABLE(tau_q)
        rho_b <- OPEN_i(BLOCK, q)
        IF WINS(i, BLOCK, q, rho_b, p_b) THEN
            U <- MERGE(T, Buffer)
            U <- {x in U : slot(x) < q}
            parent <- FORK_CHOICE(U, q - 1)
            CREATE signed valid block B extending parent in slot q with rho_b,
                including pending valid transactions
            BROADCAST <PROPOSE, U, B>_i
        END IF
    END UPON

VOTE
    UPON time tau_q + Delta while mode = AWAKE DO
        PROCESS_AVAILABLE(tau_q + Delta)
        C <- {m = <PROPOSE, U, B> in Buffer : slot(B) = q}
        IF C is not empty THEN
            m <- a proposal in C minimizing block(m).rho_b.y
            T <- MERGE(T, view(m) union {block(m)})
        END IF
        rho_v <- OPEN_i(VOTE, q)
        IF WINS(i, VOTE, q, rho_v, p_v) THEN
            head <- FORK_CHOICE(T, q - 1)
            CREATE signed vote v = <VOTE, i, q, rho_v, H(head)>_i
            BROADCAST <PIECE, v>
        END IF
    END UPON

FAST-CONFIRM
    UPON time tau_q + 2 * Delta while mode = AWAKE DO
        PROCESS_AVAILABLE(tau_q + 2 * Delta)
        T <- MERGE(T, Buffer)
        C <- {B in T : B is a block AND SUPPORT(T, B, q) >= Q_fast}
        IF C is not empty THEN
            B <- a block in C of maximum height
            fast <- ADVANCE(fast, B)
        END IF
    END UPON

CONFIRM
    UPON time tau_q + 3 * Delta while mode != ASLEEP DO
        PROCESS_AVAILABLE(tau_q + 3 * Delta)
        T <- MERGE(T, Buffer)
        mode <- AWAKE
        head <- FORK_CHOICE(T, q)
        slow <- the highest block B on CHAIN(head) satisfying
            B = GENESIS OR slot(B) <= q - lambda
        candidate <- ADVANCE(fast, slow)
        confirmed <- ADVANCE(confirmed, candidate)
        OUTPUT CHAIN(confirmed) as the confirmed ledger
    END UPON

SLEEP AND REJOIN
    UPON being put to sleep by the environment DO
        mode <- ASLEEP
    END UPON

    UPON waking from sleep DO
        mode <- DREAMY
        PROCESS_AVAILABLE(current global time)
    END UPON
```
