"""Provision a dedicated local benchmark CA; never changes the OS trust store."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import ssl
import subprocess

from fresh_state_acceptance import write_json
from safety_guards import SafetyError, require
from safety_state import _safe_existing_directory

TLS_ROOT = Path("D:/ASG-Tools/asg-benchmark-tls-v1")
OPENSSL = Path("C:/Program Files/Git/usr/bin/openssl.exe")
SERVER = "server"


def invoke(executable, *args):
    result = subprocess.run([str(executable), *map(str, args)], capture_output=True,
                            timeout=30, check=False, shell=False)
    require(result.returncode == 0, "lab_tls_command_failed")
    return result.stdout


def protect_directory(path):
    # Apply an explicit inheritable DACL before generating any private key.
    script = r'''
$ErrorActionPreference = 'Stop'
$p = 'D:/ASG-Tools/asg-benchmark-tls-v1'
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$acl = New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetOwner($sid)
$acl.SetAccessRuleProtection($true, $false)
foreach ($id in @($sid, ([System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')))) {
    $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
        $id, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl.AddAccessRule($rule)
}
Set-Acl -LiteralPath $p -AclObject $acl
$actual = Get-Acl -LiteralPath $p
$rules = @($actual.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
$identities = @($rules | ForEach-Object { $_.IdentityReference.Value })
if (-not $actual.AreAccessRulesProtected -or $rules.Count -ne 2 -or
    $identities -notcontains $sid.Value -or $identities -notcontains 'S-1-5-18' -or
    @($rules | Where-Object { $_.IsInherited -or $_.AccessControlType -ne 'Allow' }).Count -ne 0) {
    throw 'ACL verification failed'
}
'''
    require(path == TLS_ROOT and os.name == "nt", "tls_acl_platform")
    invoke("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)


def fingerprint(path):
    der = ssl.PEM_cert_to_DER_cert(path.read_text(encoding="ascii"))
    return hashlib.sha256(der).hexdigest()


def verify_material(root, openssl):
    root = _safe_existing_directory(root)
    server = _safe_existing_directory(root / SERVER)
    require(set(p.name for p in server.iterdir()) == {"fullchain.pem", "privkey.pem"},
            "tls_server_inventory")
    ca = root / "ca.pem"
    leaf = server / "fullchain.pem"
    key = server / "privkey.pem"
    for path in (ca, root / "ca.cer", leaf, key):
        info = path.lstat()
        require(path.is_file() and not path.is_symlink() and info.st_nlink == 1
                and not getattr(info, "st_file_attributes", 0) & 0x400, "tls_material_path")
    require(not os.path.lexists(root / "ca.key"), "tls_ca_private_key_present")
    for path in (ca, leaf):
        invoke(openssl, "x509", "-in", path, "-checkend", "600", "-noout")
    invoke(openssl, "verify", "-CAfile", ca, "-purpose", "sslserver", "-verify_ip", "127.0.0.1", leaf)
    invoke(openssl, "verify", "-CAfile", ca, "-purpose", "sslserver", "-verify_hostname", "localhost", leaf)
    require(invoke(openssl, "x509", "-in", leaf, "-pubkey", "-noout").strip() ==
            invoke(openssl, "pkey", "-in", key, "-pubout").strip(), "tls_key_mismatch")
    digest = fingerprint(ca)
    require(hashlib.sha256((root / "ca.cer").read_bytes()).hexdigest() == digest, "tls_ca_der_mismatch")
    return {"ca_sha256": digest, "server_sha256": fingerprint(leaf),
            "server_directory": str(server), "verification": "chain_ip_dns_and_key_match"}


def provision(root, openssl, *, acl):
    _safe_existing_directory(root.parent)
    root.mkdir(exist_ok=False, mode=0o700)
    acl(root)
    server = root / SERVER
    server.mkdir(mode=0o700)
    ca_key, ca = root / "ca.key", root / "ca.pem"
    csr, ext = root / "server.csr", root / "server.ext"
    # No external config or DNS dependency. Private CA key is not retained after issuance.
    conf = root / "ca.cnf"
    conf.write_text("[req]\ndistinguished_name=dn\n[dn]\n", encoding="ascii")
    ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                   "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n", encoding="ascii")
    try:
        invoke(openssl, "req", "-config", conf, "-x509", "-newkey", "rsa:3072", "-nodes", "-sha256",
               "-days", "31", "-subj", "/CN=ASG Benchmark Lab CA", "-keyout", ca_key, "-out", ca,
               "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext",
               "keyUsage=critical,keyCertSign,cRLSign", "-addext",
               "nameConstraints=critical,permitted;IP:127.0.0.1/255.255.255.255,permitted;DNS:localhost")
        invoke(openssl, "req", "-config", conf, "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
               "-subj", "/CN=localhost", "-keyout", server / "privkey.pem", "-out", csr)
        invoke(openssl, "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key,
               "-set_serial", "0x" + os.urandom(16).hex(), "-days", "30", "-sha256", "-extfile", ext,
               "-out", server / "fullchain.pem")
    finally:
        # Unlinking is not forensic secure erasure. Keep the protected directory even on failure.
        ca_key.unlink(missing_ok=True)
    invoke(openssl, "x509", "-in", ca, "-outform", "DER", "-out", root / "ca.cer")
    result = verify_material(root, openssl)
    write_json(root / "public-receipt.json", result)
    return result


def verify_lab():
    observed = verify_material(TLS_ROOT, OPENSSL)
    saved = json.loads((TLS_ROOT / "public-receipt.json").read_text(encoding="utf-8"))
    require(observed == saved, "tls_receipt_changed")
    return observed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provision", action="store_true")
    args = parser.parse_args()
    require(os.name == "nt", "windows_lab_required")
    result = provision(TLS_ROOT, OPENSSL, acl=protect_directory) if args.provision else verify_lab()
    print(json.dumps({**result, "windows_trust_modified": False}, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (SafetyError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, SafetyError) else type(exc).__name__))
        raise SystemExit(1)
