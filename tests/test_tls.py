import ssl

from echotrap import tls


def test_server_context_enforces_mtls(certs_dir):
    ctx = tls.build_server_context(certs_dir)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2


def test_client_tls_args(certs_dir):
    args = tls.client_tls(certs_dir)
    assert args["verify"].endswith("ca.crt")
    assert args["cert"][0].endswith("client.crt")
    assert args["cert"][1].endswith("client.key")
