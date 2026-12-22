"""Unit and integration tests for hermes-irc-extras standalone plugin."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import socket
import ssl
import sys
import types
from typing import Any
from unittest.mock import MagicMock, call

import pytest

# Import our plugin modules
import hermes_irc_extras.patches as patches_mod
from hermes_irc_extras import register


class _FakeIRCConnection:
    """Fake asyncio reader/writer representation."""

    def __init__(self, responses=None, *, sock=None, hold_open=False):
        self.responses = list(responses or [])
        self.written_lines = []
        self._closed = False
        self._sock = sock
        self._hold_open = hold_open
        self._close_event = asyncio.Event()

    def write(self, data):
        self.written_lines.append(data)

    async def drain(self):
        await asyncio.sleep(0)

    def is_closing(self):
        return self._closed

    def at_eof(self):
        return self._closed

    def get_extra_info(self, name, default=None):
        if name == "socket":
            return self._sock
        return default

    async def readline(self):
        await asyncio.sleep(0.001)
        if self.responses:
            return self.responses.pop(0)
        if self._hold_open and not self._closed:
            await self._close_event.wait()
        return b""

    async def readuntil(self, separator=b"\n"):
        return await self.readline()

    async def read(self, n=-1):
        return await self.readline()

    def close(self):
        self._closed = True
        self._close_event.set()

    async def wait_closed(self):
        await asyncio.sleep(0)


class TestIRCAllowInvalidSSLStandalonePlugin:
    """Tests the patching and verification behavior of the standalone plugin."""

    _SSL_KEYS = (
        "IRC_SERVER",
        "IRC_PORT",
        "IRC_NICKNAME",
        "IRC_CHANNEL",
        "IRC_USE_TLS",
        "IRC_ALLOW_INVALID_SSL",
    )

    @pytest.fixture(autouse=True)
    def setup_patches_and_clean_env(self, monkeypatch):
        # 1. Clear any environment variables
        for key in self._SSL_KEYS:
            monkeypatch.delenv(key, raising=False)

        # 2. Reset the patched flag so we re-patch for testing
        patches_mod._patched = False

        # 3. Apply the patches dynamically
        register()
        patches_mod._apply_irc_patches()

        # Import patched module
        import plugins.platforms.irc.adapter as adapter_mod
        self.adapter_mod = adapter_mod

    def _tls_config(self, **extra):
        from gateway.config import PlatformConfig
        base = {
            "server": "irc.internal.test",
            "port": 6697,
            "nickname": "hermes",
            "channel": "#test",
            "use_tls": True,
        }
        base.update(extra)
        return PlatformConfig(enabled=True, extra=base)

    # ── flag resolution ──────────────────────────────────────────────

    def test_defaults_to_off(self):
        assert self.adapter_mod._allow_invalid_ssl({}) is False
        assert self.adapter_mod.IRCAdapter(self._tls_config()).allow_invalid_ssl is False

    @pytest.mark.parametrize("value", ["true", "TRUE", "1", "yes", " true "])
    def test_env_truthy_values_enable(self, monkeypatch, value):
        monkeypatch.setenv("IRC_ALLOW_INVALID_SSL", value)
        assert self.adapter_mod._allow_invalid_ssl({}) is True
        assert self.adapter_mod.IRCAdapter(self._tls_config()).allow_invalid_ssl is True

    def test_env_false_disables_even_when_extra_enables(self, monkeypatch):
        """Env wins over config.yaml, same as every other IRC knob."""
        monkeypatch.setenv("IRC_ALLOW_INVALID_SSL", "false")
        assert self.adapter_mod._allow_invalid_ssl({"allow_invalid_ssl": True}) is False
        adapter = self.adapter_mod.IRCAdapter(self._tls_config(allow_invalid_ssl=True))
        assert adapter.allow_invalid_ssl is False

    def test_read_from_extra_config(self):
        assert self.adapter_mod._allow_invalid_ssl({"allow_invalid_ssl": True}) is True
        adapter = self.adapter_mod.IRCAdapter(self._tls_config(allow_invalid_ssl=True))
        assert adapter.allow_invalid_ssl is True

    @pytest.mark.parametrize("val", ["true", "1", "yes", "TRUE", " true "])
    def test_read_from_extra_config_string_truthy(self, val):
        assert self.adapter_mod._allow_invalid_ssl({"allow_invalid_ssl": val}) is True
        adapter = self.adapter_mod.IRCAdapter(self._tls_config(allow_invalid_ssl=val))
        assert adapter.allow_invalid_ssl is True

    @pytest.mark.parametrize("val", ["false", "0", "no", "FALSE", " false "])
    def test_read_from_extra_config_string_falsy(self, val):
        assert self.adapter_mod._allow_invalid_ssl({"allow_invalid_ssl": val}) is False
        adapter = self.adapter_mod.IRCAdapter(self._tls_config(allow_invalid_ssl=val))
        assert adapter.allow_invalid_ssl is False

    def test_blank_env_falls_through_to_extra(self, monkeypatch):
        """A cleared field in .env must not override config.yaml."""
        monkeypatch.setenv("IRC_ALLOW_INVALID_SSL", "")
        assert self.adapter_mod._allow_invalid_ssl({"allow_invalid_ssl": True}) is True

    # ── context construction ─────────────────────────────────────────

    def test_context_verifies_when_disabled(self):
        ctx = self.adapter_mod._build_ssl_context(False)
        assert ctx.check_hostname is True
        assert ctx.verify_mode == ssl.CERT_REQUIRED

    def test_context_skips_verification_when_enabled(self):
        ctx = self.adapter_mod._build_ssl_context(True)
        assert ctx.check_hostname is False
        assert ctx.verify_mode == ssl.CERT_NONE

    # ── blast radius: the global ssl module must stay untouched ──────

    def test_global_ssl_module_is_not_patched(self):
        """register() + _apply_irc_patches() must not mutate the stdlib ssl module."""
        original = ssl.create_default_context

        patches_mod._patched = False
        register()
        patches_mod._apply_irc_patches()

        assert ssl.create_default_context is original
        assert ssl.create_default_context.__module__ == "ssl"
        # ...while the adapter's own `ssl` name is shimmed and still resolves members.
        assert self.adapter_mod.ssl is not ssl
        assert self.adapter_mod.ssl.CERT_NONE is ssl.CERT_NONE
        assert self.adapter_mod.ssl.SSLContext is ssl.SSLContext

    def test_flag_does_not_leak_into_other_tls_consumers(self, monkeypatch):
        """IRC_ALLOW_INVALID_SSL must not weaken non-IRC TLS in the same process."""
        monkeypatch.setenv("IRC_ALLOW_INVALID_SSL", "true")

        ctx = ssl.create_default_context()
        assert ctx.check_hostname is True
        assert ctx.verify_mode == ssl.CERT_REQUIRED

        # The IRC adapter's shimmed name still honours the flag.
        irc_ctx = self.adapter_mod.ssl.create_default_context()
        assert irc_ctx.check_hostname is False
        assert irc_ctx.verify_mode == ssl.CERT_NONE

    # ── end-to-end through the two connect paths ─────────────────────

    @pytest.mark.asyncio
    async def test_connect_uses_unverified_context(self, monkeypatch):
        """adapter.connect() hands an unverified context to open_connection."""
        monkeypatch.setenv("IRC_ALLOW_INVALID_SSL", "true")

        # Keep the identity lock out of the picture (it touches real state).
        # Stub at the adapter level — stable across hermes-agent versions.
        monkeypatch.setattr(
            self.adapter_mod.IRCAdapter, "_acquire_platform_lock", lambda self, *a, **kw: True
        )
        monkeypatch.setattr(
            self.adapter_mod.IRCAdapter, "_release_platform_lock", lambda self: None
        )

        captured = {}

        async def _fake_open(host, port, **kwargs):
            captured["ssl"] = kwargs.get("ssl")
            # Abort here: we only care about the context, not the handshake.
            raise OSError("connection refused")

        monkeypatch.setattr(self.adapter_mod.asyncio, "open_connection", _fake_open)

        adapter = self.adapter_mod.IRCAdapter(self._tls_config())
        assert await adapter.connect() is False

        ctx = captured["ssl"]
        assert isinstance(ctx, ssl.SSLContext)
        assert ctx.check_hostname is False
        assert ctx.verify_mode == ssl.CERT_NONE

    @pytest.mark.asyncio
    async def test_connect_verifies_by_default(self, monkeypatch):
        monkeypatch.setattr(
            self.adapter_mod.IRCAdapter, "_acquire_platform_lock", lambda self, *a, **kw: True
        )
        monkeypatch.setattr(
            self.adapter_mod.IRCAdapter, "_release_platform_lock", lambda self: None
        )

        captured = {}

        async def _fake_open(host, port, **kwargs):
            captured["ssl"] = kwargs.get("ssl")
            raise OSError("connection refused")

        monkeypatch.setattr(self.adapter_mod.asyncio, "open_connection", _fake_open)

        adapter = self.adapter_mod.IRCAdapter(self._tls_config())
        assert await adapter.connect() is False

        ctx = captured["ssl"]
        assert ctx.check_hostname is True
        assert ctx.verify_mode == ssl.CERT_REQUIRED

    @pytest.mark.asyncio
    async def test_standalone_send_uses_unverified_context(self, monkeypatch):
        """The out-of-process cron sender honours the flag too."""
        from gateway.config import PlatformConfig

        monkeypatch.setenv("IRC_SERVER", "irc.internal.test")
        monkeypatch.setenv("IRC_CHANNEL", "#cron")
        monkeypatch.setenv("IRC_NICKNAME", "hermesbot")
        monkeypatch.setenv("IRC_USE_TLS", "true")
        monkeypatch.setenv("IRC_ALLOW_INVALID_SSL", "true")

        conn = _FakeIRCConnection([b":server 001 hermesbot-cron :Welcome"])
        captured = {}

        async def _fake_open(host, port, **kwargs):
            captured["ssl"] = kwargs.get("ssl")
            return conn, conn

        monkeypatch.setattr(self.adapter_mod.asyncio, "open_connection", _fake_open)

        result = await self.adapter_mod._standalone_send(
            PlatformConfig(enabled=True, extra={}),
            "hermesuser",  # bare nick: no JOIN handshake to script
            "hello",
        )
        assert result.get("success") is True

        ctx = captured["ssl"]
        assert isinstance(ctx, ssl.SSLContext)
        assert ctx.check_hostname is False
        assert ctx.verify_mode == ssl.CERT_NONE

    @pytest.mark.asyncio
    async def test_standalone_send_skips_tls_entirely_without_use_tls(self, monkeypatch):
        """allow-invalid is irrelevant on a plaintext connection."""
        from gateway.config import PlatformConfig

        monkeypatch.setenv("IRC_SERVER", "irc.internal.test")
        monkeypatch.setenv("IRC_CHANNEL", "#cron")
        monkeypatch.setenv("IRC_NICKNAME", "hermesbot")
        monkeypatch.setenv("IRC_USE_TLS", "false")
        monkeypatch.setenv("IRC_ALLOW_INVALID_SSL", "true")

        conn = _FakeIRCConnection([b":server 001 hermesbot-cron :Welcome"])
        captured = {}

        async def _fake_open(host, port, **kwargs):
            captured["ssl"] = kwargs.get("ssl")
            return conn, conn

        monkeypatch.setattr(self.adapter_mod.asyncio, "open_connection", _fake_open)

        result = await self.adapter_mod._standalone_send(
            PlatformConfig(enabled=True, extra={}),
            "hermesuser",
            "hello",
        )
        assert result.get("success") is True
        assert captured["ssl"] is None


# ── Config surface (Desktop UI / WebUI exposure) ──────────────────────────


class TestIRCAllowInvalidSSLConfigSurfacePlugin:

    def test_listed_in_optional_env_vars(self):
        from hermes_cli.config_defaults import OPTIONAL_ENV_VARS

        info = OPTIONAL_ENV_VARS.get("IRC_ALLOW_INVALID_SSL")
        assert info is not None, "IRC_ALLOW_INVALID_SSL missing from OPTIONAL_ENV_VARS"
        assert info["description"]
        assert info["prompt"]
        assert info["password"] is False
        assert info["category"] == "messaging"


# ── TCP keepalive on IRCAdapter.connect ───────────────────────────────────


class TestIRCTCPKeepalivePatch:
    """Verify TCP keepalive is configured on the IRC transport socket on connect."""

    _ENV_KEYS = (
        "IRC_SERVER",
        "IRC_PORT",
        "IRC_NICKNAME",
        "IRC_CHANNEL",
        "IRC_USE_TLS",
        "IRC_ALLOW_INVALID_SSL",
        "IRC_ENABLE_CHANNEL_LOGGING",
        "IRC_CHANNEL_LOG_DB_PATH",
        "IRC_CHANNEL_LOG_RETENTION_DAYS",
        "IRC_NICKSERV_PASSWORD",
        "IRC_SERVER_PASSWORD",
        "HERMES_HOME",
    )

    @pytest.fixture(autouse=True)
    def setup_patches(self, monkeypatch, tmp_path):
        for key in self._ENV_KEYS:
            monkeypatch.delenv(key, raising=False)
        monkeypatch.setenv("HERMES_HOME", str(tmp_path / "profile"))

        patches_mod._patched = False
        register()
        patches_mod._apply_irc_patches()

        import plugins.platforms.irc.adapter as adapter_mod

        # Stub platform locks at the adapter level — stable across hermes-agent versions.
        monkeypatch.setattr(
            adapter_mod.IRCAdapter, "_acquire_platform_lock", lambda self, *a, **kw: True
        )
        monkeypatch.setattr(
            adapter_mod.IRCAdapter, "_release_platform_lock", lambda self: None
        )
        self.adapter_mod = adapter_mod

    def _adapter(self):
        from gateway.config import PlatformConfig

        cfg = PlatformConfig(
            enabled=True,
            extra={
                "server": "irc.internal.test",
                "port": 6697,
                "nickname": "hermes",
                "channel": "#test",
                "use_tls": False,
            },
        )
        return self.adapter_mod.IRCAdapter(cfg)

    async def _connect_with_sock(self, monkeypatch, sock):
        conn = _FakeIRCConnection(
            [b":server 001 hermes :Welcome\r\n"],
            sock=sock,
            hold_open=True,
        )

        async def _fake_open(host, port, **kwargs):
            return conn, conn

        monkeypatch.setattr(self.adapter_mod.asyncio, "open_connection", _fake_open)

        adapter = self._adapter()
        try:
            result = await adapter.connect()
        finally:
            conn.close()
            if adapter._recv_task and not adapter._recv_task.done():
                adapter._recv_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await adapter._recv_task
        return result

    @pytest.mark.asyncio
    async def test_connect_configures_keepalive_on_socket(self, monkeypatch, caplog):
        mock_sock = MagicMock()

        with caplog.at_level(logging.DEBUG, logger="hermes_irc_extras.patches"):
            result = await self._connect_with_sock(monkeypatch, mock_sock)

        assert result is True

        expected = [call(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)]
        if hasattr(socket, "TCP_KEEPIDLE"):
            expected.append(call(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60))
        elif hasattr(socket, "TCP_KEEPALIVE"):
            expected.append(call(socket.IPPROTO_TCP, socket.TCP_KEEPALIVE, 60))
        if hasattr(socket, "TCP_KEEPINTVL"):
            expected.append(call(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10))
        if hasattr(socket, "TCP_KEEPCNT"):
            expected.append(call(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3))

        assert mock_sock.setsockopt.call_args_list == expected
        assert any(
            rec.levelno == logging.DEBUG and "keepalive" in rec.message.lower()
            for rec in caplog.records
        )

    @pytest.mark.asyncio
    async def test_connect_succeeds_when_socket_is_none(self, monkeypatch, caplog):
        with caplog.at_level(logging.WARNING, logger="hermes_irc_extras.patches"):
            result = await self._connect_with_sock(monkeypatch, None)

        assert result is True
        assert any(
            rec.levelno == logging.WARNING and "keepalive" in rec.message.lower()
            for rec in caplog.records
        )

    @pytest.mark.asyncio
    async def test_connect_succeeds_when_setsockopt_raises_oserror(self, monkeypatch, caplog):
        """SO_KEEPALIVE failure skips tuning; connection still succeeds."""
        mock_sock = MagicMock()
        mock_sock.setsockopt.side_effect = OSError("operation not supported")

        with caplog.at_level(logging.WARNING, logger="hermes_irc_extras.patches"):
            result = await self._connect_with_sock(monkeypatch, mock_sock)

        assert result is True
        # SO_KEEPALIVE failed, so tuning knobs are skipped (early return).
        assert mock_sock.setsockopt.call_count == 1
        assert any(
            rec.levelno == logging.WARNING and "operation not supported" in rec.message
            for rec in caplog.records
        )

    @pytest.mark.asyncio
    async def test_tuning_continues_when_only_tuning_knob_fails(self, monkeypatch, caplog):
        """A tuning knob failure must not skip later tuning knobs."""
        call_log: list[tuple] = []
        idle_label = "TCP_KEEPIDLE" if hasattr(socket, "TCP_KEEPIDLE") else "TCP_KEEPALIVE"

        class _SelectiveFailSock:
            def setsockopt(self, level, optname, value):
                call_log.append((level, optname, value))
                # Fail the idle tuning knob (not SO_KEEPALIVE), matching level.
                is_idle = level == socket.IPPROTO_TCP and (
                    (hasattr(socket, "TCP_KEEPIDLE") and optname == socket.TCP_KEEPIDLE)
                    or (hasattr(socket, "TCP_KEEPALIVE") and optname == socket.TCP_KEEPALIVE)
                )
                if is_idle:
                    raise OSError("ENOPROTOOPT")

        mock_sock = _SelectiveFailSock()

        with caplog.at_level(logging.WARNING, logger="hermes_irc_extras.patches"):
            result = await self._connect_with_sock(monkeypatch, mock_sock)

        assert result is True
        assert (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1) in call_log
        # Options after the failure must still have been attempted.
        if hasattr(socket, "TCP_KEEPINTVL"):
            assert (socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10) in call_log
        if hasattr(socket, "TCP_KEEPCNT"):
            assert (socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3) in call_log
        # The warning must name the failed option.
        assert any(
            rec.levelno == logging.WARNING
            and idle_label in rec.message
            and "ENOPROTOOPT" in rec.message
            for rec in caplog.records
        )

    @pytest.mark.asyncio
    async def test_no_idle_knob_logs_warning(self, monkeypatch, caplog):
        """When neither TCP_KEEPIDLE nor TCP_KEEPALIVE exists, warn but continue."""
        mock_sock = MagicMock()

        monkeypatch.delattr(socket, "TCP_KEEPIDLE", raising=False)
        monkeypatch.delattr(socket, "TCP_KEEPALIVE", raising=False)

        with caplog.at_level(logging.WARNING, logger="hermes_irc_extras.patches"):
            result = await self._connect_with_sock(monkeypatch, mock_sock)

        assert result is True
        calls = mock_sock.setsockopt.call_args_list
        # SO_KEEPALIVE must still be set.
        assert call(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1) in calls
        # Tuning after the warning must still be applied.
        if hasattr(socket, "TCP_KEEPINTVL"):
            assert call(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10) in calls
        if hasattr(socket, "TCP_KEEPCNT"):
            assert call(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3) in calls
        assert any(
            rec.levelno == logging.WARNING and "no TCP idle-timeout knob" in rec.message
            for rec in caplog.records
        )

    @pytest.mark.asyncio
    async def test_reapplying_patches_does_not_double_wrap_connect(self, monkeypatch):
        first_wrapped = self.adapter_mod.IRCAdapter.connect
        assert getattr(first_wrapped, patches_mod._WRAPPED_ATTR, False) is True

        patches_mod._patched = False
        patches_mod._apply_irc_patches()

        assert self.adapter_mod.IRCAdapter.connect is first_wrapped

        mock_sock = MagicMock()
        result = await self._connect_with_sock(monkeypatch, mock_sock)
        assert result is True
        keepalive_calls = [
            c
            for c in mock_sock.setsockopt.call_args_list
            if c == call(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        ]
        assert len(keepalive_calls) == 1

    def test_patch_connect_handles_missing_class_or_method(self, caplog):
        empty_mod = types.SimpleNamespace()
        no_connect_mod = types.SimpleNamespace(IRCAdapter=type("IRCAdapter", (), {}))

        with caplog.at_level(logging.WARNING, logger="hermes_irc_extras.patches"):
            patches_mod._patch_connect(empty_mod)
            patches_mod._patch_connect(no_connect_mod)

        warnings = [rec.message for rec in caplog.records if rec.levelno == logging.WARNING]
        assert any("IRCAdapter class not found" in msg for msg in warnings)
        assert any("IRCAdapter has no connect" in msg for msg in warnings)

    @pytest.mark.asyncio
    async def test_failed_connect_does_not_touch_socket(self, monkeypatch, caplog):
        """When connect() returns False (open_connection raises), no keepalive."""
        keepalive_calls: list[Any] = []
        monkeypatch.setattr(
            patches_mod, "_enable_tcp_keepalive", lambda adapter: keepalive_calls.append(adapter)
        )

        async def _fake_open(host, port, **kwargs):
            raise OSError("connection refused")

        monkeypatch.setattr(self.adapter_mod.asyncio, "open_connection", _fake_open)

        adapter = self._adapter()
        with caplog.at_level(logging.DEBUG, logger="hermes_irc_extras.patches"):
            result = await adapter.connect()

        assert result is False
        assert keepalive_calls == []
        # No keepalive-related logs from our logger specifically.
        our_records = [
            r for r in caplog.records if r.name == "hermes_irc_extras.patches"
        ]
        assert not any("keepalive" in r.message.lower() for r in our_records)

    @pytest.mark.asyncio
    async def test_macos_tcp_keepalive_fallback(self, monkeypatch, caplog):
        """On macOS, TCP_KEEPALIVE is used when TCP_KEEPIDLE is absent."""
        mock_sock = MagicMock()

        # Capture the real TCP_KEEPIDLE value before removing it.
        real_keepidle = getattr(socket, "TCP_KEEPIDLE", None)

        # Simulate macOS: TCP_KEEPALIVE exists, TCP_KEEPIDLE does not.
        monkeypatch.delattr(socket, "TCP_KEEPIDLE", raising=False)
        monkeypatch.setattr(socket, "TCP_KEEPALIVE", 0x10, raising=False)

        with caplog.at_level(logging.DEBUG, logger="hermes_irc_extras.patches"):
            result = await self._connect_with_sock(monkeypatch, mock_sock)

        assert result is True
        calls = mock_sock.setsockopt.call_args_list
        assert call(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1) in calls
        assert call(socket.IPPROTO_TCP, 0x10, 60) in calls  # TCP_KEEPALIVE=60
        # The real TCP_KEEPIDLE must NOT have been attempted.
        if real_keepidle is not None:
            assert call(socket.IPPROTO_TCP, real_keepidle, 60) not in calls

    @pytest.mark.asyncio
    async def test_non_oserror_in_get_extra_info_still_returns_true(self, monkeypatch, caplog):
        """A non-OSError from the transport must not break a live connection."""

        class _BadWriter:
            def get_extra_info(self, name, default=None):
                raise RuntimeError("unexpected transport state")

        conn = _FakeIRCConnection([b":server 001 hermes :Welcome\r\n"], hold_open=True)
        conn.get_extra_info = _BadWriter().get_extra_info

        async def _fake_open(host, port, **kwargs):
            return conn, conn

        monkeypatch.setattr(self.adapter_mod.asyncio, "open_connection", _fake_open)

        adapter = self._adapter()
        try:
            with caplog.at_level(logging.WARNING, logger="hermes_irc_extras.patches"):
                result = await adapter.connect()
        finally:
            conn.close()
            if adapter._recv_task and not adapter._recv_task.done():
                adapter._recv_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await adapter._recv_task

        assert result is True
        assert any(
            rec.levelno == logging.WARNING and "unexpected error" in rec.message.lower()
            for rec in caplog.records
        )

    def test_apply_patches_discovers_hermes_plugins_namespace(self, monkeypatch):
        """Ensure adapter loaded under hermes_plugins.platforms__irc.adapter is patched."""
        fake_adapter = types.SimpleNamespace(
            __name__="hermes_plugins.platforms__irc.adapter",
            IRCAdapter=type(
                "IRCAdapter",
                (),
                {"__init__": lambda self, *a, **k: None, "connect": lambda self, *a, **k: True},
            ),
        )
        monkeypatch.setitem(sys.modules, "hermes_plugins.platforms__irc.adapter", fake_adapter)
        patches_mod._patched = False
        patches_mod._apply_irc_patches()
        assert getattr(fake_adapter.IRCAdapter.connect, patches_mod._WRAPPED_ATTR, False) is True

    @pytest.mark.asyncio
    async def test_keepalive_on_real_socket(self):
        """End-to-end: keepalive options land on a real loopback TCP socket."""

        async def _handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                await reader.read(1)
            finally:
                writer.close()
                await writer.wait_closed()

        server = await asyncio.start_server(_handle_client, "127.0.0.1", 0)
        writer: asyncio.StreamWriter | None = None
        try:
            port = server.sockets[0].getsockname()[1]
            _reader, writer = await asyncio.open_connection("127.0.0.1", port)

            sock = writer.get_extra_info("socket")
            assert sock is not None

            adapter = types.SimpleNamespace(_writer=writer)
            patches_mod._enable_tcp_keepalive(adapter)

            # SO_KEEPALIVE must be enabled. POSIX only guarantees non-zero;
            # macOS/BSD returns the bitmask flag (e.g. 0x0008) rather than 1.
            assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE) != 0

            if hasattr(socket, "TCP_KEEPIDLE"):
                assert sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE) == 60
            elif hasattr(socket, "TCP_KEEPALIVE"):
                assert sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPALIVE) == 60

            if hasattr(socket, "TCP_KEEPINTVL"):
                assert sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL) == 10
            if hasattr(socket, "TCP_KEEPCNT"):
                assert sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT) == 3
        finally:
            if writer is not None:
                writer.close()
                await writer.wait_closed()
            server.close()
            await server.wait_closed()
