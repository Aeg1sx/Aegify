"""Static Go client configuration checks. These fixtures never connect to a peer."""

from pathlib import Path

import pytest

from aegify.config import AegifyConfig
from aegify.scanner.engine import ScanEngine

IMPORTS = 'import ( secure "crypto/tls"; web "net/http" )'
DISABLED = "&secure.Config{InsecureSkipVerify: true}"
TRANSPORT = f"&web.Transport{{TLSClientConfig: {DISABLED}}}"


@pytest.mark.parametrize(
    ("expr", "warn"),
    [
        (TRANSPORT, True),
        (f'secure.Dial("tcp", addr, {DISABLED})', True),
        (f'secure.DialWithDialer(dialer, "tcp", addr, {DISABLED})', True),
        (f"secure.Client(conn, {DISABLED})", True),
        (TRANSPORT.replace("true", "false"), False),
        (TRANSPORT.replace("true", "flag"), False),
        (TRANSPORT.replace("true", "true, VerifyConnection: check"), False),
        (TRANSPORT.replace("true", "true, VerifyPeerCertificate: check"), False),
        (f"secure.Server(conn, {DISABLED})", False),
        (f"custom.Dial(addr, {DISABLED})", False),
        (f"&custom.Transport{{TLSClientConfig: {DISABLED}}}", False),
        (TRANSPORT.replace("secure.Config", "custom.Config"), False),
        (DISABLED, False),
    ],
)
def test_inline_tls_client_options(tmp_path: Path, expr: str, warn: bool):
    file = tmp_path / "client.go"
    file.write_text("package sample\n" + IMPORTS + "\nfunc build(){\n_ = " + expr + "\n}\n")
    config = AegifyConfig()
    config.llm.enabled = False
    config.storage.backend = "memory"
    scan = ScanEngine(config=config).scan_files(tmp_path, [file])
    matches = [f for f in scan.findings if f.rule_id == "AEG-CRYPTO-003"]
    assert scan.status == "completed"
    assert [(f.line_start, f.disposition.value) for f in matches] == (
        [(4, "advisory")] if warn else []
    )


@pytest.mark.parametrize(
    ("statement", "declaration"),
    [
        ("true := false", ""),
        ("", "var true = false"),
        ("", "const ( true = false )"),
    ],
)
def test_redeclared_go_boolean_is_not_a_tls_opt_out(
    tmp_path: Path, statement: str, declaration: str
):
    file = tmp_path / "client.go"
    file.write_text(
        f"package sample\n{IMPORTS}\nfunc build(){{\n{statement}\n_ = {TRANSPORT}\n}}\n"
    )
    peer = tmp_path / "flags.go"
    peer.write_text(f"package sample\n{declaration}\n")
    config = AegifyConfig()
    config.llm.enabled = False
    config.storage.backend = "memory"
    scan = ScanEngine(config=config).scan_files(tmp_path, [file, peer])
    assert scan.status == "completed"
    assert not [f for f in scan.findings if f.rule_id == "AEG-CRYPTO-003"]
