import os


CONTROL_SOCKET_ENV = "UDP_HOLE_PUNCH_CONTROL_SOCKET"


def default_control_socket() -> str:
    return os.environ.get(CONTROL_SOCKET_ENV, f"/tmp/udp-hole-punch-{os.getuid()}.sock")
