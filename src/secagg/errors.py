"""The error types of the package.

Every check that the design specification says must end in an abort raises
ProtocolError. The caller (the client state machine) turns it into an abort
of the round. Nothing is partly accepted: a function either returns a fully
checked value or raises.
"""


class ProtocolError(Exception):
    """A received message or a computed value broke a rule of the protocol."""


class KeyFileError(Exception):
    """A key file could not be read: wrong format, wrong client, or failed authentication."""


class DemoError(Exception):
    """A process of the demonstration failed or did not finish in time."""
