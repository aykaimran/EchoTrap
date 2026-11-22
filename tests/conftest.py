import os
import socket

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CERTS = os.path.join(ROOT, "certs")


@pytest.fixture(scope="session")
def certs_dir():
    """The generated certs. Skip TLS tests if they haven't been created yet."""
    if not os.path.exists(os.path.join(CERTS, "server.crt")):
        pytest.skip("certs not generated; run `bash generate_certs.sh` first")
    return CERTS


@pytest.fixture
def get_free_port():
    def _free():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        return port

    return _free
