"""Private PostgreSQL for local demos and real-Broker tests.

Each fixture owns its own loopback server, trust root and non-superuser
database owner. Never use an environment database or an installed service.
"""

import argparse
from contextlib import contextmanager
import ctypes as c
import ctypes.util
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import uuid


@contextmanager
def isolated_client():
    # libpq can consult PGHOSTADDR and PGSERVICE in addition to an explicit
    # hostname. The demo seeder imports this helper outside its CLI.
    saved = {key: value for key, value in os.environ.items() if key.startswith("PG")}
    for key in saved:
        del os.environ[key]
    try:
        yield
    finally:
        os.environ.update(saved)


def pg_bin():
    supplied = os.environ.get("AGENT_ACCESS_TEST_PG_BIN")
    if supplied:
        return Path(supplied).resolve(strict=True)
    if postgres := shutil.which("postgres"):
        return Path(postgres).resolve().parent
    if shutil.which("pg_config"):
        return Path(subprocess.check_output(["pg_config", "--bindir"], text=True).strip())
    raise RuntimeError("Set AGENT_ACCESS_TEST_PG_BIN to the PostgreSQL 16+ server bin directory")


class LocalPostgres:
    def __init__(self, directory):
        self.root = Path(directory).absolute()
        self.bin = pg_bin()
        self.data = self.root / "data"
        self.info = self.root / "fixture.json"
        self.env = {"PATH": os.environ["PATH"], "HOME": str(self.root), "LC_ALL": "C", "TZ": "UTC"}
        lib = self.bin.parent / "lib"
        if lib.is_dir():
            self.env["LD_LIBRARY_PATH"] = str(lib)

    def run(self, *args, stdin=subprocess.DEVNULL):
        result = subprocess.run(args, cwd=self.root, env=self.env, stdin=stdin,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        if result.returncode or (args[0] == self.bin / "postgres" and b"ERROR:" in result.stderr):
            raise RuntimeError(f"Private database {Path(args[0]).name} failed. Check local server tools and permissions.")

    def port(self):
        if (self.root.is_symlink() or self.data.is_symlink() or self.info.is_symlink()
                or self.root.stat().st_uid != os.getuid() or self.root.stat().st_mode & 0o077):
            raise ValueError("Expected a private, owned PostgreSQL fixture")
        info = json.loads(self.info.read_text())
        if (info.get("kind") != "broker-test-postgresql-v1" or info.get("directory") != str(self.root)
                or not isinstance(info.get("port"), int) or not 1 <= info["port"] <= 65535):
            raise ValueError("Unrecognized PostgreSQL fixture")
        return info["port"]

    def start(self):
        self.port()
        if (self.data / "postmaster.pid").exists():
            self.run(self.bin / "pg_ctl", "-D", self.data, "status")
            return
        self.run(self.bin / "pg_ctl", "-D", self.data, "-l", self.root / "server.log", "-w", "-t", "30", "start")

    def stop(self):
        if not self.root.exists():
            return
        self.port()
        if (self.data / "postmaster.pid").exists():
            self.run(self.bin / "pg_ctl", "-D", self.data, "-m", "fast", "-w", "-t", "30", "stop")

    @staticmethod
    def free_port():
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            return listener.getsockname()[1]

    def start_new(self):
        # pg_ctl appends to the server log. Only consider diagnostics from
        # this attempt and never expose them in the fixture response.
        log = self.root / "server.log"
        for attempt in range(4):
            port = self.free_port()
            with (self.data / "postgresql.conf").open("a") as settings:
                settings.write(f"\nport={port}\n")
            self.info.write_text(json.dumps({"kind": "broker-test-postgresql-v1",
                                             "directory": str(self.root), "port": port}))
            offset = log.stat().st_size if log.exists() else 0
            try:
                self.start()
                return port
            except RuntimeError:
                if attempt == 3 or (self.data / "postmaster.pid").exists() or not log.exists():
                    raise
                with log.open("rb") as diagnostics:
                    diagnostics.seek(offset)
                    if not any(b"could not bind IPv4 address" in line and b"Address already in use" in line
                               for line in diagnostics):
                        raise

    def create(self):
        self.root.mkdir(mode=0o700)
        self.run(self.bin / "initdb", "-D", self.data, "-U", "fixture_admin", "--encoding=UTF8",
                 "--locale=C", "--auth=reject", "--no-instructions")
        major = int((self.data / "PG_VERSION").read_text().strip())
        if major < 16:
            raise RuntimeError("PostgreSQL 16 or later is required")
        password = secrets.token_hex(32)
        fd = os.open(self.root / "password", os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as output:
            output.write(password + "\n")
        with tempfile.TemporaryFile(dir=self.root) as commands:
            commands.write((
                f"CREATE ROLE broker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{password}';\n"
                "CREATE DATABASE broker OWNER broker;\n"
            ).encode())
            commands.seek(0)
            self.run(self.bin / "postgres", "--single", "-D", self.data, "postgres", stdin=commands)
        (self.data / "pg_hba.conf").write_text(
            "hostssl broker broker 127.0.0.1/32 scram-sha-256\n"
            "host all all all reject\nlocal all all reject\n"
        )
        keys = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
        self.run("openssl", "req", "-new", "-x509", *keys, "-days", "365",
                 "-subj", "/CN=Local fixture CA", "-keyout", "ca.key", "-out", "ca.crt",
                 "-addext", "basicConstraints=critical,CA:TRUE")
        self.run("openssl", "req", "-new", *keys, "-subj", "/CN=127.0.0.1",
                 "-keyout", "data/server.key", "-out", "server.csr")
        (self.root / "extensions").write_text("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
        self.run("openssl", "x509", "-req", "-days", "365", "-in", "server.csr",
                 "-CA", "ca.crt", "-CAkey", "ca.key", "-set_serial", "2",
                 "-extfile", "extensions", "-out", "data/server.crt")
        for name in ("server.csr", "ca.key", "extensions"):
            (self.root / name).unlink()
        with (self.data / "postgresql.conf").open("a") as settings:
            settings.write("\nlisten_addresses='127.0.0.1'\nunix_socket_directories=''\n"
                           "ssl=on\nssl_min_protocol_version='TLSv1.2'\nlog_min_error_statement='panic'\n")
        try:
            port = self.start_new()
        except BaseException:
            if self.info.exists():
                self.stop()
            raise
        return f"""
[postgresql]
host = "127.0.0.1"
port = {port}
database = "broker"
user = "broker"
tls = "verify"
ca_file = {json.dumps(str(self.root / "ca.crt"), ensure_ascii=False)}
password_file = {json.dumps(str(self.root / "password"), ensure_ascii=False)}

[managed_store]
type = "postgresql"
deployment_id = "{uuid.uuid4()}"
"""

    def query(self, statement):
        """Fixed fixture SQL only. Never emit the server's raw diagnostics."""
        port = self.port()
        if not (self.data / "postmaster.pid").is_file():
            raise RuntimeError("The private fixture server is stopped")
        lib = self.bin.parent / "lib"
        candidates = (lib / "libpq.so.5", lib / "libpq.5.dylib")
        name = next((str(p) for p in candidates if p.is_file()), None) or ctypes.util.find_library("pq")
        if name is None:
            raise RuntimeError("Fixture SQL requires the PostgreSQL libpq client library")
        pq = c.CDLL(name)
        ptr, string, integer = c.c_void_p, c.c_char_p, c.c_int

        def bind(symbol, result, *params):
            fn = getattr(pq, symbol)
            fn.argtypes, fn.restype = list(params), result
            return fn

        connection = bind("PQconnectdbParams", ptr, c.POINTER(string), c.POINTER(string), integer)
        status = bind("PQstatus", integer, ptr)
        execute = bind("PQexec", ptr, ptr, string)
        finish = bind("PQfinish", None, ptr)
        clear = bind("PQclear", None, ptr)
        result_status = bind("PQresultStatus", integer, ptr)
        rows = bind("PQntuples", integer, ptr)
        columns = bind("PQnfields", integer, ptr)
        value = bind("PQgetvalue", string, ptr, integer, integer)
        params = dict(host="127.0.0.1", port=str(port), user="broker", dbname="broker",
                      sslmode="verify-full", sslrootcert=str(self.root / "ca.crt"),
                      password=(self.root / "password").read_text().rstrip("\n"),
                      connect_timeout="5", channel_binding="require",
                      options="-c statement_timeout=5000 -c lock_timeout=2000")

        def array(items):
            return (string * (len(params) + 1))(*(s.encode() for s in items), None)

        with isolated_client():
            conn = connection(array(params), array(params.values()), 0)
        try:
            if not conn or status(conn) != 0:
                raise RuntimeError("Private PostgreSQL connection failed")
            result = execute(conn, statement.encode())
            try:
                if not result or result_status(result) not in (1, 2):
                    raise RuntimeError("Private PostgreSQL operation failed")
                return [tuple(value(result, i, j).decode() for j in range(columns(result)))
                        for i in range(rows(result))]
            finally:
                if result:
                    clear(result)
        finally:
            if conn:
                finish(conn)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["create", "start", "stop", "fail-lookup", "restore-lookup"])
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    db = LocalPostgres(args.directory)
    if args.command == "create":
        print(db.create())
    elif args.command == "start":
        db.start()
    elif args.command == "stop":
        db.stop()
    elif args.command == "fail-lookup":
        # Token use requires UPDATE, even at SELECT FOR UPDATE. Vary a
        # role privilege without altering the managed schema fingerprint.
        db.query("REVOKE UPDATE ON main.broker_tokens FROM broker")
    else:
        db.query("GRANT UPDATE ON main.broker_tokens TO broker")


if __name__ == "__main__":
    main()
