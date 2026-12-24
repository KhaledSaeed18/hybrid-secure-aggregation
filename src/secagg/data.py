"""The training sample of each client: a small picture of a digit (design section 9).

The pictures are drawn from a font in this file, so nothing has to be downloaded and
every run uses exactly the same inputs.
"""

import numpy as np

from secagg.params import MAX_CLIENTS

IMAGE_SIDE = 28  # 28 x 28 = 784, the number of model inputs
CELL_SIDE = 4    # one font cell becomes a 4 x 4 block of pixels

# Each digit is 7 rows of 5 cells. "#" is ink (1.0) and "." is background (0.0).
FONT = {
    0: (".###.",
        "#...#",
        "#..##",
        "#.#.#",
        "##..#",
        "#...#",
        ".###."),
    1: ("..#..",
        ".##..",
        "..#..",
        "..#..",
        "..#..",
        "..#..",
        ".###."),
    2: (".###.",
        "#...#",
        "....#",
        "...#.",
        "..#..",
        ".#...",
        "#####"),
    3: ("#####",
        "...#.",
        "..#..",
        "...#.",
        "....#",
        "#...#",
        ".###."),
    4: ("...#.",
        "..##.",
        ".#.#.",
        "#..#.",
        "#####",
        "...#.",
        "...#."),
    5: ("#####",
        "#....",
        "####.",
        "....#",
        "....#",
        "#...#",
        ".###."),
    6: ("..##.",
        ".#...",
        "#....",
        "####.",
        "#...#",
        "#...#",
        ".###."),
    7: ("#####",
        "....#",
        "...#.",
        "..#..",
        ".#...",
        ".#...",
        ".#..."),
    8: (".###.",
        "#...#",
        "#...#",
        ".###.",
        "#...#",
        "#...#",
        ".###."),
    9: (".###.",
        "#...#",
        "#...#",
        ".####",
        "....#",
        "...#.",
        ".##.."),
}


def digit_image(digit: int) -> np.ndarray:
    """Return a 28x28 picture of the digit as a float64 vector of shape (784,)."""
    if digit not in FONT:
        raise ValueError("digit must be 0..9")
    cells = np.array([[1.0 if cell == "#" else 0.0 for cell in row] for row in FONT[digit]])
    # Repeat every cell along both axes: 7 x 5 cells become 28 x 20 pixels.
    drawing = cells.repeat(CELL_SIDE, axis=0).repeat(CELL_SIDE, axis=1)
    height, width = drawing.shape
    top = (IMAGE_SIDE - height) // 2
    left = (IMAGE_SIDE - width) // 2
    image = np.zeros((IMAGE_SIDE, IMAGE_SIDE))
    image[top:top + height, left:left + width] = drawing
    return image.ravel()  # row order, the input order of the model


def render_image(x: np.ndarray) -> str:
    """Draw a picture of 784 values as 28 lines of text."""
    rows = np.asarray(x).reshape(IMAGE_SIDE, IMAGE_SIDE)
    return "\n".join("".join("#" if value >= 0.5 else "." for value in row) for row in rows)


def default_sample(client_id: int) -> tuple[np.ndarray, int]:
    """Return (picture, label) for a client: client i holds the digit i.

    Different digits make it visible whose input an attack has recovered.
    """
    if type(client_id) is not int or not 1 <= client_id <= MAX_CLIENTS:
        raise ValueError(f"client id must be 1 to {MAX_CLIENTS}")
    return digit_image(client_id), client_id
