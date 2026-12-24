"""Checks the built-in digit pictures (interfaces, data.py; design specification, section 9)."""
import numpy as np
import pytest

from secagg.data import default_sample, digit_image, render_image


@pytest.mark.parametrize("digit", range(10))
def test_a_digit_image_is_a_float64_vector_of_784_values(digit):
    """data.py: digit_image returns a 28x28 picture flattened to shape (784,)."""
    image = digit_image(digit)
    assert image.shape == (784,)
    assert image.dtype == np.float64


@pytest.mark.parametrize("digit", range(10))
def test_a_digit_image_has_values_between_0_and_1(digit):
    """data.py and design section 9: the sample is scaled to [0, 1]."""
    image = digit_image(digit)
    assert image.min() >= 0.0
    assert image.max() <= 1.0


@pytest.mark.parametrize("digit", range(10))
def test_a_digit_image_is_the_same_on_every_call(digit):
    """data.py: digit_image is deterministic."""
    assert np.array_equal(digit_image(digit), digit_image(digit))


@pytest.mark.parametrize("digit", range(10))
def test_a_digit_image_is_not_all_zero(digit):
    """data.py: none of the ten images is all zero."""
    assert np.any(digit_image(digit) != 0.0)


def test_the_ten_digit_images_are_all_different():
    """data.py: the ten images are all different."""
    images = {digit_image(digit).tobytes() for digit in range(10)}
    assert len(images) == 10


@pytest.mark.parametrize("digit", [-1, 10])
def test_a_digit_outside_0_to_9_is_rejected(digit):
    """data.py: ValueError unless 0 <= digit <= 9."""
    with pytest.raises(ValueError):
        digit_image(digit)


@pytest.mark.parametrize("client_id", [1, 2, 3, 4, 5])
def test_the_default_sample_of_a_client_is_the_digit_of_its_id(client_id):
    """data.py: default_sample is (digit_image(client_id), client_id)."""
    x, label = default_sample(client_id)
    assert np.array_equal(x, digit_image(client_id))
    assert label == client_id


@pytest.mark.parametrize("client_id", [-1, 0, 8, 9])
def test_there_is_no_default_sample_outside_the_seven_possible_clients(client_id):
    """data.py: ValueError for an id that is not 1..7."""
    with pytest.raises(ValueError):
        default_sample(client_id)


def test_render_image_draws_28_lines_of_28_characters():
    """Interface: the picture as text."""
    lines = render_image(digit_image(3)).splitlines()
    assert len(lines) == 28
    assert all(len(line) == 28 and set(line) <= {"#", "."} for line in lines)


def test_render_image_marks_values_of_at_least_one_half():
    """Interface: '#' where the value is at least 0.5, in row order."""
    image = np.zeros((28, 28))
    image[0, 0] = 1.0
    image[0, 27] = 0.5
    image[1, 0] = 0.49
    image[2, 3] = 0.9
    image[27, 26] = 0.7
    expected = [["."] * 28 for _ in range(28)]
    for row, column in [(0, 0), (0, 27), (2, 3), (27, 26)]:
        expected[row][column] = "#"
    assert render_image(image.ravel()).splitlines() == ["".join(row) for row in expected]
