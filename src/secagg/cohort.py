"""The clients of a run: their number, their ids and the threshold (design, sections 2 and 12b).

DS-28: a client takes the number from its own roster and from nothing else. The server is told
it when it starts. A message never sets it (DS-1, DS-5).
"""

from dataclasses import dataclass

from secagg.params import MAX_CLIENTS, MIN_CLIENTS


@dataclass(frozen=True)
class Cohort:
    """The clients 1 to n of one run, with n from MIN_CLIENTS to MAX_CLIENTS.

    The value is passed on explicitly. A global would let one part of a program run with
    another number than the rest without anyone noticing.
    """

    n: int

    def __post_init__(self) -> None:
        # bool is a subclass of int: Cohort(True) must not mean one client.
        if not isinstance(self.n, int) or isinstance(self.n, bool):
            raise ValueError("the number of clients must be a whole number")
        if not MIN_CLIENTS <= self.n <= MAX_CLIENTS:
            raise ValueError(f"the number of clients must be {MIN_CLIENTS} to {MAX_CLIENTS}")

    @property
    def ids(self) -> tuple[int, ...]:
        """Return the client ids 1 to n."""
        return tuple(range(1, self.n + 1))

    @property
    def threshold(self) -> int:
        """Return t, the shares that rebuild a secret and the answers that let a step go on.

        DS-29: t = max(3, floor(n / 2) + 1). The majority makes two different signed survivor
        lists impossible (DS-21); the floor of three keeps every sum above two updates.
        """
        return max(MIN_CLIENTS, self.n // 2 + 1)

    @property
    def allows_recovery(self) -> bool:
        """Return whether a client may be missing at all: not with three clients."""
        return self.threshold < self.n

    def has(self, client_id) -> bool:
        """Whether client_id is one of the ids 1 to n, as an int."""
        # True == 1 and 1.0 == 1 in Python, so the type is checked as well.
        return type(client_id) is int and client_id in self.ids

    def check_id(self, client_id: int) -> None:
        """Raise ValueError unless client_id is one of the ids 1 to n, as an int."""
        if not self.has(client_id):
            raise ValueError(f"client id must be 1 to {self.n}")

    def check_recovery(self) -> None:
        """Raise ValueError unless dropout recovery is possible with this number."""
        if not self.allows_recovery:
            raise ValueError(
                f"dropout recovery needs at least {MIN_CLIENTS + 1} clients: with {self.n}, "
                f"all {self.threshold} would have to answer"
            )

    @classmethod
    def of(cls, ids) -> "Cohort":
        """Return the cohort whose ids are exactly `ids`; ValueError if they are not 1 to n."""
        ids = list(ids)
        cohort = cls(len(ids))
        if not all(map(cohort.has, ids)) or sorted(ids) != list(cohort.ids):
            raise ValueError(f"the client ids must be exactly 1 to {cohort.n}")
        return cohort


# DS-21 for every allowed number: two different survivor lists would need 2t signatures.
for _n in range(MIN_CLIENTS, MAX_CLIENTS + 1):
    assert 2 * Cohort(_n).threshold > _n
del _n
