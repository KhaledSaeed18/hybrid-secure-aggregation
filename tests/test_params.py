"""Checks relations between the protocol constants (design specification, section 2)."""
from secagg import params


def test_the_fixed_numbers_of_five_clients_are_gone():
    """DS-28: the number is a Cohort, passed on, never a constant of the package."""
    removed = ("N_CLIENTS", "CLIENT_IDS", "THRESHOLD", "ROUNDMSG_BYTES", "ROUNDMSG_HEADER_BYTES")
    for name in removed:
        assert not hasattr(params, name)


def test_no_domain_separation_label_is_a_prefix_of_another():
    """DS-12: the labels separate the four uses, so no two may be confused."""
    labels = [params.LABEL_KEX, params.LABEL_KEYS, params.LABEL_FP, params.LABEL_MASK]
    assert len(set(labels)) == 4
    for first in labels:
        for second in labels:
            if first != second:
                assert not second.startswith(first)


def test_the_format_constants_and_bounds_have_the_specified_values():
    """Sections 2, 5 and 8: magic values, sizes, the overflow bound and the iteration count."""
    assert params.KEYFILE_MAGIC != params.ROUNDMSG_MAGIC
    assert len(params.KEYFILE_MAGIC) == 12
    assert len(params.ROUNDMSG_MAGIC) == 12
    assert params.D == 25450
    assert (params.MIN_CLIENTS, params.DEFAULT_CLIENTS, params.MAX_CLIENTS) == (3, 5, 7)
    # Section 8: seven clients fit below 2^31, eight would reach it exactly.
    assert params.MAX_CLIENTS * params.CLIP * params.SCALE < params.MODULUS / 2
    assert 8 * params.CLIP * params.SCALE == params.MODULUS / 2
    assert params.PBKDF2_ITERATIONS == 600000
