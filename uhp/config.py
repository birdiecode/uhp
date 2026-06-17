import os


CONTROL_SOCKET_ENV = "UDP_HOLE_PUNCH_CONTROL_SOCKET"
IDENTITY_FILE_ENV = "UHP_IDENTITY_FILE"


def default_control_socket() -> str:
    return os.environ.get(CONTROL_SOCKET_ENV, f"/tmp/udp-hole-punch-{os.getuid()}.sock")


def default_identity_file() -> str:
    return os.environ.get(
        IDENTITY_FILE_ENV,
        os.path.expanduser("~/.config/uhp/identity.key"),
    )
