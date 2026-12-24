# Copyright (C) 2026 Atanas Atanasov (IceVeritas)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Local, read-only bitcoin-cli adapter. Credentials travel only through stdin."""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
from pathlib import Path
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

ADAPTER_VERSION = "1.1.0"


class BitcoinRPCError(RuntimeError):
    pass


@dataclass(frozen=True)
class BitcoinRPCConfig:
    # The first six fields retain the positional v1.0 API. None selects env/default.
    bitcoin_cli: str = "/usr/local/bin/bitcoin-cli"
    conf: str = "/etc/bitcoin/bitcoin.conf"
    datadir: str = str(Path.home() / ".bitcoin")
    use_sudo: bool = False
    timeout_sec: int = 20
    noipcconnect: bool = True
    auth_mode: str | None = None
    host: str | None = None
    port: int | None = None
    user: str | None = None
    pass_file: str | None = None

    def __post_init__(self):
        for field, env, default in (("auth_mode", "BITCOIN_RPC_AUTH_MODE", "cookie"),
                                    ("host", "BITCOIN_RPC_HOST", "127.0.0.1"),
                                    ("port", "BITCOIN_RPC_PORT", 8332),
                                    ("user", "BITCOIN_RPC_USER", None),
                                    ("pass_file", "BITCOIN_RPC_PASS_FILE", None)):
            if getattr(self, field) is None:
                object.__setattr__(self, field, os.environ.get(env, default))
        try:
            if isinstance(self.port, bool):
                raise ValueError
            object.__setattr__(self, "port", int(self.port))
            if not 1 <= self.port <= 65535 or isinstance(self.timeout_sec, bool) or self.timeout_sec <= 0:
                raise ValueError
        except (ValueError, TypeError):
            raise BitcoinRPCError("RPC_CONFIG_INVALID") from None
        if self.auth_mode not in {"rpcauth", "cookie"} or self.host != "127.0.0.1":
            raise BitcoinRPCError("RPC_LOCAL_AUTH_CONFIG_INVALID")
        if self.auth_mode == "rpcauth":
            if self.use_sudo or not self.user or not re.fullmatch(r"[A-Za-z0-9_.-]+", self.user) or not self.pass_file:
                raise BitcoinRPCError("RPC_RPCAUTH_CONFIG_INCOMPLETE_OR_CONTRADICTORY")
        elif self.user is not None or self.pass_file is not None:
            raise BitcoinRPCError("RPC_COOKIE_CONFIG_CONTRADICTORY")
        if not self.noipcconnect:
            raise BitcoinRPCError("RPC_LOCAL_TCP_REQUIRED")


class BitcoinCoreRPC:
    ALLOWED_METHODS = frozenset({"getblockchaininfo", "getnetworkinfo", "getblockcount", "getblockhash", "getblockheader"})

    def __init__(self, config: BitcoinRPCConfig | None = None):
        self.config = config or BitcoinRPCConfig()

    def _command(self, method: str, params: tuple[Any, ...], use_sudo: bool | None = None) -> list[str]:
        if method not in self.ALLOWED_METHODS:
            raise BitcoinRPCError("RPC_METHOD_NOT_ALLOWED")
        if method == "getblockhash":
            valid = len(params) == 1 and type(params[0]) is int and 0 <= params[0] <= 0x7fffffff
        elif method == "getblockheader":
            valid = (len(params) in (1, 2) and isinstance(params[0], str)
                     and re.fullmatch(r"[0-9a-fA-F]{64}", params[0]) is not None
                     and (len(params) == 1 or type(params[1]) is bool
                          or (isinstance(params[1], str) and params[1] in ("true", "false"))))
        else:
            valid = not params
        if not valid:
            raise BitcoinRPCError("RPC_PARAMETERS_INVALID")
        c = self.config
        elevated = c.use_sudo if use_sudo is None else use_sudo
        if elevated and (not c.use_sudo or c.auth_mode != "cookie"):
            raise BitcoinRPCError("RPC_ELEVATION_NOT_AUTHORIZED")
        command = [shutil.which(c.bitcoin_cli) or c.bitcoin_cli]
        if elevated and os.geteuid() != 0:
            sudo = shutil.which("sudo")
            if not sudo:
                raise BitcoinRPCError("RPC_SUDO_UNAVAILABLE")
            command = [sudo, "-n", "--", *command]
        command += [f"-conf={c.conf}", f"-datadir={c.datadir}", "-noipcconnect",
                    f"-rpcconnect={c.host}", f"-rpcport={c.port}"]
        if c.auth_mode == "rpcauth":
            command += [f"-rpcuser={c.user}", "-stdinrpcpass"]
        command += [method, *(str(x).lower() if isinstance(x, bool) else str(x) for x in params)]
        return command

    def _password_stream(self):
        fd = None
        try:
            fd = os.open(self.config.pass_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or not 0 < info.st_size <= 4096:
                raise BitcoinRPCError("RPC_PASSWORD_FILE_UNSAFE_OR_EMPTY")
            stream = os.fdopen(fd, "rb")
            fd = None
            return stream
        except OSError:
            raise BitcoinRPCError("RPC_PASSWORD_FILE_UNAVAILABLE") from None
        finally:
            if fd is not None:
                os.close(fd)

    def call(self, method: str, *params: Any) -> Any:
        command = self._command(method, params)
        stream = self._password_stream() if self.config.auth_mode == "rpcauth" else None
        try:
            result = subprocess.run(command, stdin=stream, check=False, capture_output=True,
                                    text=True, timeout=self.config.timeout_sec, shell=False)
        except subprocess.TimeoutExpired:
            raise BitcoinRPCError("RPC_TIMEOUT") from None
        except OSError:
            raise BitcoinRPCError("RPC_NODE_UNAVAILABLE") from None
        finally:
            if stream is not None:
                stream.close()
        # Never relay subprocess output or exception payloads into forensic logs.
        if result.returncode:
            raise BitcoinRPCError("RPC_CALL_FAILED")
        output = result.stdout.strip()
        if method == "getblockhash" and re.fullmatch(r"[0-9a-fA-F]{64}", output):
            return output.lower()
        try:
            response = json.loads(output)
        except (ValueError, TypeError):
            raise BitcoinRPCError("RPC_INVALID_RESPONSE") from None
        if method == "getblockhash":
            if not isinstance(response, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", response):
                raise BitcoinRPCError("RPC_INVALID_BLOCK_HASH")
            return response.lower()
        if method == "getblockcount":
            if type(response) is not int or response < 0:
                raise BitcoinRPCError("RPC_INVALID_HEIGHT")
        elif not isinstance(response, dict):
            raise BitcoinRPCError("RPC_INVALID_RESPONSE")
        return response

    def getblockchaininfo(self): return self.call("getblockchaininfo")
    def getnetworkinfo(self): return self.call("getnetworkinfo")
    def getblockcount(self): return self.call("getblockcount")
    def getblockhash(self, height): return self.call("getblockhash", height)
    def getblockheader(self, block_hash): return self.call("getblockheader", block_hash, "true")

    def node_snapshot(self):
        b, n = self.getblockchaininfo(), self.getnetworkinfo()
        return {"rpc_adapter_version": ADAPTER_VERSION,
                **{k:b.get(k) for k in ("chain", "blocks", "headers", "bestblockhash", "verificationprogress", "initialblockdownload", "pruned", "pruneheight")},
                **{k:n.get(k) for k in ("version", "subversion")},
                "rpc_methods": sorted(self.ALLOWED_METHODS), "authentication": self.config.auth_mode,
                "checked_at_utc": datetime.now(timezone.utc).isoformat()}
