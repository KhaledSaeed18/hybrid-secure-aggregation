"""Protocol constants (design specification, section 2).

DS-1: nothing in this file may be set or changed by a message from the server.
Every client has these values built in.
"""

import sys

# --- parties (section 2). The number of a run is a Cohort (cohort.py), taken from the roster.
MIN_CLIENTS = 3                # also the smallest number of updates in one sum (DS-29)
MAX_CLIENTS = 7                # the overflow bound of section 8
DEFAULT_CLIENTS = 5
SERVER_ID = 0                  # the server's id in an ABORT and in its own key file

# --- asymmetric parts: about 128-bit strength
DH_BYTES = 384                 # a 3072-bit Diffie-Hellman value, left-padded with zeros
RSA_BITS = 3072
RSA_PUBLIC_EXPONENT = 65537
SIG_BYTES = 384                # an RSA-3072 signature
PSS_SALT_BYTES = 32

# --- symmetric parts and hashing
HASH_BYTES = 32                # SHA-256
AES_KEY_BYTES = 32             # AES-256
CTR_INITIAL_BLOCK = bytes(16)  # safe only because every mask key is used once (DS-9)

# --- key file (section 3)
KEYFILE_MAGIC = b"SECAGG-KF-v1"
PBKDF2_ITERATIONS = 600_000
PBKDF2_MAX_ITERATIONS = 6_000_000  # needed because the count is used before the tag can be checked
PBKDF2_SALT_BYTES = 16
GCM_NONCE_BYTES = 12
GCM_TAG_BYTES = 16

# --- domain-separation labels: ASCII, no terminator (DS-12)
LABEL_KEX = b"secagg/kex/v1"    # signed key advert
LABEL_KEYS = b"secagg/keys/v1"  # key-list hash T
LABEL_FP = b"secagg/fp/v1"      # signed fingerprint
LABEL_MASK = b"secagg/mask/v1"  # HKDF info for a mask key
LABEL_MODEL = b"secagg/model/v1"  # round message signed by the server (section 12a)
LABEL_KEX2 = b"secagg/kex2/v1"    # signed advert with two public values (section 12b)
LABEL_KEYS2 = b"secagg/keys2/v1"  # key-list hash T over both public values
LABEL_SHARE = b"secagg/share/v1"  # channel key and associated data of a share pair
LABEL_SELF = b"secagg/self/v1"    # HKDF info for the key of a self mask
LABEL_ALIVE = b"secagg/alive/v1"  # signed survivor list

# --- number encoding (section 8)
MODULUS_BITS = 32
MODULUS = 1 << MODULUS_BITS    # R: one mask element is exactly 4 keystream bytes
SCALE_BITS = 24
SCALE = 1 << SCALE_BITS        # F: fixed-point scale
CLIP = 16.0                    # C: bound on every element of an update
# Overflow bound: MAX_CLIENTS * CLIP * SCALE = 7 * 2^28 < 2^31, so a sum never wraps.
# With 8 clients it would reach 2^31 exactly, which decodes as -2^31.
assert MAX_CLIENTS * int(CLIP) * SCALE < MODULUS // 2

# --- model (section 9)
N_IN = 784
N_HIDDEN = 32
N_OUT = 10
D = N_HIDDEN * N_IN + N_HIDDEN + N_OUT * N_HIDDEN + N_OUT  # 25,450 parameters
ACTIVATION_RELU = 1
LOSS_SOFTMAX_CROSS_ENTROPY = 1
BATCH_SIZE = 1
DEFAULT_LOCAL_STEPS = 1        # what an honest server asks for unless told otherwise
MAX_LOCAL_STEPS = 10           # the server chooses the number, so the client needs a limit

# --- round message (section 5). Its length depends on the number of clients: roundmsg.py.
ROUNDMSG_MAGIC = b"SECAGG-RM-v1"
# DS-15: with weights this small and a sample in [0, 1] the update is always finite. So
# whether a client aborts never depends on its private sample.
WEIGHT_LIMIT = 1.0e6


def largest_training_value(steps: int) -> int:
    """Return a bound on every value that occurs in `steps` local steps (section 9).

    It holds for all weights up to WEIGHT_LIMIT, learning rates up to 1 and samples in [0, 1].
    Whole numbers, because the result may be larger than any float64.
    """
    # One step makes the largest weight at most (N_IN + 2) times larger.
    weight = int(WEIGHT_LIMIT) * (N_IN + 2) ** (steps - 1)
    hidden = (N_IN + 1) * weight                      # a1 = max(W1 x + b1, 0)
    output = N_HIDDEN * weight * hidden + weight      # z2 = W2 a1 + b2
    return 2 * output                                 # z2 - max(z2) in the softmax


# DS-15 for several steps: a larger limit must not be possible without noticing.
assert largest_training_value(MAX_LOCAL_STEPS) < int(sys.float_info.max)

# --- evidence record (section 12a)
EVIDENCE_MAGIC = b"SECAGG-EV-v1"

# --- dropout recovery (section 12b)
# The threshold t depends on the number of clients: Cohort.threshold (DS-29).
SEED_BYTES = 32                # b_i, the seed of a self mask
SHARE_BYTES = 384              # one Shamir share, an integer below q

# --- transport (section 4)
MAX_FRAME_BYTES = 16 * 1024 * 1024
TIMEOUT_SECONDS = 10.0
# With recovery the server may first wait 10 s for a silent client, so the others wait longer
# for the three messages that follow an upload (section 12b, time limits).
RECOVERY_WAIT_SECONDS = 30.0
