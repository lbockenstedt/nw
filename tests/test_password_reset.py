"""Aruba reset semantics, prompt safety, persistence and bounded recovery."""
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import asyncssh
import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from test_credential_check import run

import password_reset as reset

_real_channel = reset._channel


def device():
    """Create an explicitly SSH-managed CX fixture."""
    return {"address": "switch.invalid", "username": "operator", "object_type": "cx_switch", "transport": "ssh"}


def versions():
    """Supply newest and recovery versions in the hub's wire order."""
    return [{"version": 2, "credential": {"username": "operator", "password": "new-test"}},
            {"version": 1, "credential": {"username": "operator", "password": "old-test"}}]


@pytest.mark.parametrize("error,code", [
    (asyncssh.PermissionDenied, "authentication_refused"),
    (TimeoutError, "connection_failed"),
    (OSError, "connection_failed"),
])
def test_prechange_reset_failure_has_sanitized_reason(monkeypatch, error, code):
    """Auth refusal and unavailable transport remain Unknown but are distinguishable."""
    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/fixture/known_hosts")
    monkeypatch.delenv("LM_NW_SSH_DEBUG", raising=False)

    async def connect(*args):
        """Fail before any device configuration can change."""
        raise error("private-device-output")

    monkeypatch.setattr(reset, "_connect", connect)
    result = run(reset.reset(device(), versions()))
    assert result["status"] == "ERROR" and result["reason_code"] == code
    assert "private-device-output" not in str(result)


@pytest.mark.parametrize("port", [True, 0, 65536, "invalid"])
def test_invalid_inventory_endpoint_has_distinct_outcome(fixture, port):
    """Invalid endpoints never connect, consume the callback or resemble configuration refusal."""
    attempts = []
    result = run(reset.reset({**device(), "port": port}, versions(), on_attempt=lambda: attempts.append(True)))
    assert result["reason_code"] == "invalid_endpoint" and result["status"] == "ERROR"
    assert not fixture["logins"] and not attempts


def test_prechange_cancellation_propagates_without_configuration_writes(fixture, monkeypatch):
    """Cancellation before any password write is not a connection-failure result."""
    import asyncio

    async def cancelled(*args):
        """Cancel before opening an authenticated session."""
        raise asyncio.CancelledError()

    monkeypatch.setattr(reset, "_connect", cancelled)
    with pytest.raises(asyncio.CancelledError):
        run(reset.reset(device(), versions()))
    assert not fixture["changes"] and not fixture["commands"]


@pytest.mark.parametrize("boundary", ["verify", "save"])
@pytest.mark.parametrize("recovery_fails", [False, True])
def test_postchange_cancellation_retains_verified_or_uncertain_recovery(fixture, monkeypatch, boundary, recovery_fails):
    """Cancellation after a write retains bounded recovery and never claims reset success."""
    import asyncio
    fixture["fail_recovery"] = recovery_fails
    original_connect, original_channel = reset._connect, reset._channel
    cancelled = []

    async def connect(*args):
        """Cancel the fresh new-password verification once."""
        if boundary == "verify" and len(fixture["changes"]) == 1 and not cancelled:
            cancelled.append(True)
            raise asyncio.CancelledError()
        return await original_connect(*args)

    async def channel(connection):
        """Cancel persistence once while preserving the original recovery session."""
        cli = await original_channel(connection)
        command = cli.command

        async def execute(value):
            """Only the first post-write save is interrupted."""
            if (boundary == "save" and value == "copy running-config startup-config"
                    and len(fixture["changes"]) == 1 and not cancelled):
                cancelled.append(True)
                raise asyncio.CancelledError()
            return await command(value)

        cli.command = execute
        return cli

    monkeypatch.setattr(reset, "_connect", connect)
    monkeypatch.setattr(reset, "_channel", channel)
    response = run(reset.reset(device(), versions()))
    assert response["status"] == "ERROR" and cancelled
    assert response["reason_code"] == ("cancelled_uncertain" if recovery_fails else "cancelled_recovered")
    assert ("manual recovery required" if recovery_fails else "restored and verified") in response["message"]
    assert fixture["password"] == "old-test"
    if boundary == "save":
        assert fixture["startup"] == "RESTORED"
    assert "new-test" not in str(response) and "old-test" not in str(response)


@pytest.mark.parametrize("boundary", ["command", "saved_config", "reconnect"])
def test_second_cancellation_during_recovery_reports_uncertainty(fixture, monkeypatch, boundary):
    """Interrupted recovery reports unknown without claiming a restored password."""
    import asyncio
    original_connect, original_channel = reset._connect, reset._channel
    cancelled = []
    channels = []

    async def connect(*args):
        """Interrupt the recovery verification, not the initial login."""
        assert args[3] == "/fixture/known_hosts"
        if boundary == "reconnect" and len(fixture["changes"]) > 1:
            cancelled.append("recovery")
            asyncio.current_task().cancel()
            await asyncio.sleep(0)
        return await original_connect(*args)

    async def channel(connection):
        """Interrupt the first save, then a chosen recovery step."""
        cli = await original_channel(connection)
        channels.append(cli)
        recovery = len(channels) > 1
        command = cli.command

        async def execute(value):
            """Raise at both post-write cancellation boundaries."""
            if not recovery and value == "copy running-config startup-config":
                cancelled.append("write")
                asyncio.current_task().cancel()
                await asyncio.sleep(0)
            if recovery and ((boundary == "command" and value == "configure terminal")
                             or (boundary == "saved_config"
                                 and value == "copy running-config startup-config")):
                cancelled.append("recovery")
                asyncio.current_task().cancel()
                await asyncio.sleep(0)
            return await command(value)

        cli.command = execute
        return cli

    monkeypatch.setattr(reset, "_connect", connect)
    monkeypatch.setattr(reset, "_channel", channel)
    result = run(reset.reset(device(), versions()))
    assert cancelled == ["write", "recovery"]
    assert result["status"] == "ERROR" and result["reason_code"] == "cancelled_uncertain"
    assert "manual recovery required" in result["message"]
    assert "old-test" not in str(result) and "new-test" not in str(result)


def test_stalled_recovery_channel_has_bounded_unknown_outcome(fixture, monkeypatch):
    """A stalled channel open cannot prevent an explicit recovery outcome."""
    import asyncio
    original_channel = reset._channel
    channels = []

    async def stalled_process(**kwargs):
        """Simulate a server that never acknowledges the recovery channel."""
        await asyncio.Event().wait()

    async def channel(connection):
        """Interrupt the initial save and stall the recovery channel."""
        if channels:
            return await _real_channel(SimpleNamespace(create_process=stalled_process))
        cli = await original_channel(connection)
        channels.append(cli)
        command = cli.command

        async def execute(value):
            """Cancel the first post-write persistence attempt."""
            if value == "copy running-config startup-config":
                asyncio.current_task().cancel()
                await asyncio.sleep(0)
            return await command(value)

        cli.command = execute
        return cli

    async def exercise():
        """Fail if the operation is still pending well after the test deadline."""
        task = asyncio.create_task(reset.reset(device(), versions()))
        done, _ = await asyncio.wait({task}, timeout=1)
        if not done:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            pytest.fail("recovery channel did not time out")
        return task.result()

    monkeypatch.setattr(reset, "_CHANNEL_OPEN_TIMEOUT", 0.02, raising=False)
    monkeypatch.setattr(reset, "_channel", channel)
    result = run(exercise())
    assert result["status"] == "ERROR" and result["reason_code"] == "cancelled_uncertain"
    assert "manual recovery required" in result["message"]
    assert "old-test" not in str(result) and "new-test" not in str(result)


@pytest.mark.parametrize("stage", ["prewrite", "success", "recovery"])
def test_cancellation_during_final_close_preserves_postwrite_outcome(fixture, monkeypatch, stage):
    """Final SSH cleanup must not erase a post-write cancellation outcome."""
    import asyncio
    original_close = reset._close
    closes = []

    async def close(connection):
        """Cancel only the original session's final cleanup."""
        closes.append(True)
        if len(closes) == (1 if stage == "prewrite" else 2):
            connection.close()
            asyncio.current_task().cancel()
            await asyncio.sleep(0)
        await original_close(connection)

    async def refuse_channel(connection):
        """Fail after connecting but before a password write."""
        raise ValueError("fixture refusal")

    if stage == "prewrite":
        monkeypatch.setattr(reset, "_channel", refuse_channel)
    if stage == "recovery":
        original_channel = reset._channel

        async def channel(connection):
            """Cancel the first save to enter recovery before final cleanup."""
            cli = await original_channel(connection)
            command = cli.command

            async def execute(value):
                """Interrupt the initial post-write save only."""
                if value == "copy running-config startup-config" and len(fixture["changes"]) == 1:
                    asyncio.current_task().cancel()
                    await asyncio.sleep(0)
                return await command(value)

            cli.command = execute
            return cli

        monkeypatch.setattr(reset, "_channel", channel)
    monkeypatch.setattr(reset, "_close", close)
    if stage == "prewrite":
        with pytest.raises(asyncio.CancelledError):
            run(reset.reset(device(), versions()))
        assert not fixture["changes"]
    else:
        result = run(reset.reset(device(), versions()))
        assert result["status"] == "ERROR" and result["reason_code"] == "cancelled_uncertain"
        assert "manual recovery required" in result["message"]
        assert "old-test" not in str(result) and "new-test" not in str(result)


@pytest.mark.parametrize("exc_type", [RuntimeError, OSError, ValueError],
                         ids=["RuntimeError", "OSError", "ValueError"])
def test_unexpected_cleanup_exception_after_write_reports_uncertainty(fixture, monkeypatch, exc_type):
    """A non-cancellation error in final SSH cleanup must not mask a post-write outcome.

    Locks in the review follow-up to #416: the `finally` block only guarded
    `asyncio.CancelledError`, so an arbitrary exception from `_close` after a
    password write propagated and hid the fact that device state was uncertain.
    Parametrized over multiple exception types so the guard stays generic
    rather than tuned to one class (#444).
    """
    original_close = reset._close
    closes = []

    async def close(connection):
        """Raise an unexpected error only during the final cleanup."""
        closes.append(True)
        if len(closes) == 2:
            raise exc_type("socket teardown exploded")
        await original_close(connection)

    monkeypatch.setattr(reset, "_close", close)
    result = run(reset.reset(device(), versions()))
    assert result["status"] == "ERROR" and result["reason_code"] == "cleanup_uncertain"
    assert "manual recovery required" in result["message"]
    assert "new-test" not in str(result) and "old-test" not in str(result)


@pytest.mark.parametrize("exc_type", [RuntimeError, OSError, ValueError],
                         ids=["RuntimeError", "OSError", "ValueError"])
def test_unexpected_cleanup_exception_before_write_propagates(fixture, monkeypatch, exc_type):
    """Before any password write an unexpected cleanup error still propagates."""
    original_close = reset._close

    async def refuse_channel(connection):
        """Fail after connecting but before a password write."""
        raise ValueError("fixture refusal")

    async def close(connection):
        """Raise an unexpected error during the pre-write cleanup."""
        raise exc_type("socket teardown exploded")

    monkeypatch.setattr(reset, "_channel", refuse_channel)
    monkeypatch.setattr(reset, "_close", close)
    with pytest.raises(exc_type):
        run(reset.reset(device(), versions()))
    assert not fixture["changes"]


@pytest.mark.parametrize("exc_type", [KeyError, TypeError, RuntimeError],
                         ids=["KeyError", "TypeError", "RuntimeError"])
def test_unexpected_recovery_exception_after_write_reports_uncertainty(fixture, monkeypatch, exc_type):
    """An unenumerated recovery failure must not escape the explicit outcome contract.

    Locks in the review follow-up to #416 tracked in #421: bounded recovery
    caught only the enumerated failure classes, so an unexpected exception type
    during recovery of a changed password propagated raw and hid the uncertain
    device state from the caller. Parametrized over unenumerated types so the
    guard stays generic rather than tuned to one class (#444).
    """
    fixture["fail_save"] = True
    original_channel = reset._channel
    count = [0]

    async def channel(connection):
        """Explode with an unenumerated type when recovery needs a fresh prompt."""
        count[0] += 1
        if count[0] > 1:
            raise exc_type("recovery channel exploded")
        return await original_channel(connection)

    monkeypatch.setattr(reset, "_channel", channel)
    result = run(reset.reset(device(), versions()))
    assert result["status"] == "ERROR"
    assert "manual recovery required" in result["message"]
    assert "restored and verified" not in result["message"]
    assert "new-test" not in str(result) and "old-test" not in str(result)


def test_unexpected_recovery_exception_during_cancellation_keeps_cancelled_uncertain(fixture, monkeypatch):
    """A cancelled reset whose recovery fails unexpectedly stays cancelled_uncertain."""
    import asyncio
    original_channel = reset._channel
    cancelled = []

    async def channel(connection):
        """Cancel the post-write save, then explode during the recovery channel."""
        cli = await original_channel(connection)
        command = cli.command
        recovery = len(cancelled) > 0

        async def execute(value):
            """Interrupt the first post-write save only."""
            if not recovery and value == "copy running-config startup-config":
                cancelled.append(True)
                raise asyncio.CancelledError()
            return await command(value)

        cli.command = execute
        return cli

    async def recovering_channel(connection):
        """Fail with an unenumerated type once recovery reopens a channel."""
        if cancelled:
            raise KeyError("recovery exploded")
        return await channel(connection)

    monkeypatch.setattr(reset, "_channel", recovering_channel)
    result = run(reset.reset(device(), versions()))
    assert result["status"] == "ERROR" and result["reason_code"] == "cancelled_uncertain"
    assert "manual recovery required" in result["message"]
    assert "new-test" not in str(result) and "old-test" not in str(result)


@pytest.fixture
def fixture(monkeypatch):
    """Simulate a switch retaining an authenticated recovery session."""
    state = {"password": "old-test", "hash": "OLD", "startup": "OLD",
             "commands": [], "changes": [], "logins": [], "fail_verify": False,
             "unsaved": False, "fail_save": False, "family": "cx_switch",
             "include_credentials": True, "manager": "operator", "fail_recovery": False}
    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/fixture/known_hosts")
    monkeypatch.delenv("LM_NW_SSH_DEBUG", raising=False)

    async def closed():
        """Close the synthetic connection."""

    connection = SimpleNamespace(close=lambda: None, wait_closed=closed)

    async def connect(d, username, password, pin):
        """Require the current password without key/agent fallback."""
        state["logins"].append(password)
        if (password != state["password"] or state["fail_verify"] and len(state["changes"]) == 1
                or state["fail_recovery"] and len(state["changes"]) > 1):
            raise asyncssh.PermissionDenied("refused")
        return connection

    class Cli:
        """Track only commands and simulated password changes."""
        process = SimpleNamespace(close=lambda: None)

        async def command(self, command):
            """Emulate config reads and saved state."""
            state["commands"].append(command)
            if command in ("show running-config", "show startup-config", "show config"):
                value = state["hash"] if command == "show running-config" else state["startup"]
                extra = "\nvlan 99" if state["unsaved"] and command == "show running-config" else ""
                if state["family"] == "aos_switch":
                    include = "include-credentials\n" if state["include_credentials"] else ""
                    return (f'; switch configuration\nhostname "SWITCH"\n{include}'
                            f'password manager user-name "{state["manager"]}" sha256 {value}'
                            f'\npassword operator user-name "reader" sha1 UNCHANGED{extra}\nSWITCH#')
                return f"hostname SWITCH\nuser operator group administrators password ciphertext {value}{extra}\nSWITCH#"
            if command in ("copy running-config startup-config", "write memory"):
                if state["fail_save"] and len(state["changes"]) == 1:
                    return "Error: failed\nSWITCH#"
                state["startup"] = state["hash"]
            return "SWITCH#"

        async def password(self, username, value, family="cx_switch"):
            """Model salted ciphertext changing on each assignment."""
            state["changes"].append((username, value))
            assert family == state["family"]
            state["password"] = value
            state["hash"] = "NEW" if value == "new-test" else "RESTORED"

    async def channel(conn):
        """Create a fresh prompt-safe channel on the authenticated session."""
        return Cli()

    monkeypatch.setattr(reset, "_connect", connect)
    monkeypatch.setattr(reset, "_channel", channel)
    return state


def test_reset_verifies_new_login_and_saved_state(fixture):
    """Success requires both new-password authentication and persisted configuration."""
    result = run(reset.reset(device(), versions()))
    assert result == {"status": "SUCCESS", "data": {"version": 2, "changed": True}}
    assert fixture["logins"] == ["new-test", "old-test", "new-test"]
    assert fixture["changes"] == [("operator", "new-test")]
    assert fixture["startup"] == "NEW"
    assert "new-test" not in str(result) and "new-test" not in str(fixture["commands"])


def test_repeat_does_not_rewrite_password_or_claim_a_new_rotation(fixture):
    """A repeated latest-password request is idempotent."""
    fixture.update(password="new-test", hash="NEW", startup="NEW")
    assert run(reset.reset(device(), versions()))["data"]["changed"] is False
    assert not fixture["changes"]
    assert not reset._failed("ERROR-SW# no page\nERROR-SW#")
    assert reset._failed("ERROR-SW# no page\nInvalid input\nERROR-SW#")


@pytest.mark.parametrize("failure", ["fail_verify", "fail_save"])
def test_failed_verification_or_save_restores_previous_password(fixture, failure):
    """Recovery verifies old authentication and, when needed, restored startup state."""
    fixture[failure] = True
    result = run(reset.reset(device(), versions()))
    assert result["status"] == "ERROR" and "restored and verified" in result["message"]
    assert fixture["password"] == "old-test"
    if failure == "fail_save":
        assert fixture["startup"] == "RESTORED"


def test_unrelated_unsaved_configuration_blocks_before_writes(fixture):
    """Do not persist another editor's pending change."""
    fixture["unsaved"] = True
    assert run(reset.reset(device(), versions()))["status"] == "ERROR"
    assert not fixture["changes"] and "copy running-config startup-config" not in fixture["commands"]


@pytest.mark.parametrize("value", ["new\nend", "new\rconfigure terminal", "new\tpassword", "x" * 33])
def test_unsafe_or_unsupported_passwords_never_connect(fixture, value):
    """Passwords cannot become CLI commands and unsupported lengths are refused."""
    candidates = versions()
    candidates[0]["credential"]["password"] = value
    assert run(reset.reset(device(), candidates))["status"] == "ERROR"
    assert not fixture["logins"] and not fixture["changes"]


def test_unsupported_platform_and_missing_host_pin_never_connect(fixture, monkeypatch):
    """No generic configuration-write fallback exists."""
    d = device()
    d["object_type"] = "gateway"
    assert run(reset.reset(d, versions()))["status"] == "ERROR"
    monkeypatch.delenv("LM_NW_KNOWN_HOSTS")
    assert run(reset.reset(device(), versions()))["status"] == "ERROR"
    assert not fixture["logins"]


def test_channel_never_sends_password_at_a_shell_prompt():
    """A vendor command rejection cannot put a secret into the command interpreter."""
    writes = []

    async def read(size):
        """Return a command rejection and manager prompt."""
        return "Invalid input\nSWITCH#"

    proc = SimpleNamespace(stdin=SimpleNamespace(write=writes.append),
                           stdout=SimpleNamespace(read=read))
    cli = reset.Channel(proc)
    with pytest.raises(ValueError):
        run(cli.password("operator", "new-test"))
    assert writes == ["user operator password\n"]


def test_channel_sends_special_character_password_only_at_both_prompts():
    """Prompted secrets are data, not shell/configuration command syntax."""
    writes = []
    replies = iter(["Changing password for user operator\nEnter password:",
                    "********\nConfirm password:", "********\nERROR-SW(config)#"])

    async def read(size):
        """Serve the documented AOS-CX dialog."""
        return next(replies)

    proc = SimpleNamespace(stdin=SimpleNamespace(write=writes.append),
                           stdout=SimpleNamespace(read=read))
    value = 'new ; " password'
    run(reset.Channel(proc).password("operator", value))
    assert writes == ["user operator password\n", value + "\n", value + "\n"]


def test_engine_rejects_foreign_reset_before_dispatch(fixture):
    """The adapter cannot be used on another tenant's visible/shared device."""
    from nw_engine import NwEngine
    engine = NwEngine([{"id": "d1", "tenant_id": "t1", **device()}])
    engine.shared_tenant_id = "t1"
    assert run(engine.reset_credential("d1", "t2", versions()))["status"] == "ERROR"
    assert not fixture["logins"]


def test_inconclusive_recovery_never_returns_success(fixture, monkeypatch):
    """Retained vault versions remain necessary when the recovery channel fails."""
    fixture["fail_verify"] = True
    original = reset._channel
    count = [0]

    async def channel(connection):
        """Lose the connection only when recovery needs a new prompt."""
        count[0] += 1
        if count[0] > 1:
            raise OSError("closed")
        return await original(connection)

    monkeypatch.setattr(reset, "_channel", channel)
    result = run(reset.reset(device(), versions()))
    assert result["status"] == "ERROR" and "manual recovery required" in result["message"]


@pytest.mark.parametrize("transport", ["ssh", "auto", None])
def test_aos_s_reset_uses_manager_account_and_write_memory(fixture, transport):
    """AOS-S verifies a new login and startup hash without changing the operator."""
    fixture["family"] = "aos_switch"
    result = run(reset.reset({**device(), "object_type": "aos_switch", "transport": transport}, versions()))
    assert result == {"status": "SUCCESS", "data": {"version": 2, "changed": True}}
    assert fixture["logins"] == ["new-test", "old-test", "new-test"]
    assert fixture["changes"] == [("operator", "new-test")]
    assert fixture["startup"] == "NEW"
    assert "show config" in fixture["commands"] and "write memory" in fixture["commands"]
    assert "copy running-config startup-config" not in fixture["commands"]
    assert "new-test" not in str(result) and "new-test" not in str(fixture["commands"])


@pytest.mark.parametrize("pending_save", [False, True])
def test_aos_s_repeat_preserves_age_and_only_finishes_password_only_save(fixture, pending_save):
    """An accepted newest AOS-S password is never reassigned."""
    fixture.update(family="aos_switch", password="new-test", hash="NEW",
                   startup="OLD" if pending_save else "NEW")
    result = run(reset.reset({**device(), "object_type": "aos_switch"}, versions()))
    assert result["data"]["changed"] is False
    assert not fixture["changes"] and fixture["startup"] == "NEW"
    assert ("write memory" in fixture["commands"]) is pending_save


@pytest.mark.parametrize("failure", ["fail_verify", "fail_save", "fail_recovery"])
def test_aos_s_failed_reset_recovers_or_reports_manual_recovery(fixture, failure):
    """Saved configuration and fresh old-password login gate a recovery claim."""
    fixture.update(family="aos_switch", fail_verify=failure != "fail_save")
    fixture[failure] = True
    result = run(reset.reset({**device(), "object_type": "aos_switch"}, versions()))
    assert result["status"] == "ERROR"
    assert ("manual recovery required" if failure == "fail_recovery"
            else "restored and verified") in result["message"]
    if failure == "fail_save":
        assert fixture["startup"] == "RESTORED"


@pytest.mark.parametrize("condition", ["missing_credentials", "other_manager", "unsaved"])
def test_aos_s_preconditions_fail_without_password_or_policy_changes(fixture, condition):
    """Never enable credential inclusion, rename a manager or save unrelated edits."""
    fixture["family"] = "aos_switch"
    if condition == "missing_credentials":
        fixture["include_credentials"] = False
    elif condition == "other_manager":
        fixture["manager"] = "someone-else"
    else:
        fixture["unsaved"] = True
    result = run(reset.reset({**device(), "object_type": "aos_switch"}, versions()))
    assert result["status"] == "ERROR"
    assert not fixture["changes"] and "write memory" not in fixture["commands"]
    assert "include-credentials" not in fixture["commands"]
    if condition == "missing_credentials":
        assert "requires include-credentials" in result["message"]


@pytest.mark.parametrize("value", ["new password", "new\nend", "x" * 65])
def test_aos_s_rejects_spaces_controls_and_excess_length_before_connect(fixture, value):
    """Apply the AOS-S password limits before contacting the switch."""
    candidates = versions()
    candidates[0]["credential"]["password"] = value
    assert run(reset.reset({**device(), "object_type": "aos_switch"}, candidates))["status"] == "ERROR"
    assert not fixture["logins"]


@pytest.mark.parametrize("enhanced", [False, True])
def test_aos_s_channel_uses_documented_prompts_and_answers_terminal_queries(enhanced):
    """Password data is sent only at manager prompts, including enhanced secure mode."""
    writes = []
    suffix = " for manager" if enhanced else ""
    replies = iter(["\x1b[6n", f"New password{suffix}:",
                    f"********\nPlease retype new password{suffix}:", "********\nSWITCH(config)#"])

    async def read(size):
        """Serve the AOS-S interactive manager dialog and a VT100 cursor query."""
        return next(replies)

    proc = SimpleNamespace(stdin=SimpleNamespace(write=writes.append),
                           stdout=SimpleNamespace(read=read))
    value = 'new;"password'
    run(reset.Channel(proc).password("operator", value, "aos_switch"))
    assert writes[0] == "password manager user-name operator\n"
    assert re.fullmatch(r"\x1b\[\d+;\d+R", writes[1])
    assert writes[2:] == [value + "\n", value + "\n"]


def test_aos_s_rejected_command_never_sends_password():
    """An unsupported manager command cannot send a secret to the CLI interpreter."""
    writes = []

    async def read(size):
        """Refuse the password command before either secret prompt."""
        return "Invalid input\nSWITCH(config)#"

    proc = SimpleNamespace(stdin=SimpleNamespace(write=writes.append),
                           stdout=SimpleNamespace(read=read))
    with pytest.raises(ValueError):
        run(reset.Channel(proc).password("operator", "new-test", "aos_switch"))
    assert writes == ["password manager user-name operator\n"]


@pytest.mark.parametrize("authentication", ["aaa authentication ssh login radius local",
                                          "AAA  authentication\tssh login radius local"])
def test_aos_s_configuration_comparison_preserves_role_username_and_other_accounts(authentication):
    """Only the named manager hash/encoding may differ between configurations."""
    before = 'include-credentials\npassword manager user-name "admin" sha1 OLD\npassword operator sha1 KEEP'
    after = before.replace("sha1 OLD", "sha256 NEW")
    assert reset._same_except_password(before, after, "admin", "aos_switch")
    assert not reset._same_except_password(before, after.replace("KEEP", "OTHER"), "admin", "aos_switch")
    with pytest.raises(ValueError):
        reset._configuration(after.replace("manager", "operator"), "admin", "aos_switch")
    with pytest.raises(ValueError, match="local-only AAA"):
        reset._configuration(before + "\n" + authentication, "admin", "aos_switch")
