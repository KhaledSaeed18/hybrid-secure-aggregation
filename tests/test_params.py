"""Checks relations between the protocol constants (design specification, section 2)."""
from secagg import params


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
    assert params.ROUNDMSG_HEADER_BYTES == 56
    assert params.ROUNDMSG_BYTES == 203656
    assert params.N_CLIENTS * params.CLIP * params.SCALE < params.MODULUS / 2
    assert not 8 * params.CLIP * params.SCALE < params.MODULUS / 2
    assert params.PBKDF2_ITERATIONS == 600000
