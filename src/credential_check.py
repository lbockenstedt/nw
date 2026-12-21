"""Bounded password-only SSH checks; never apply device configuration."""
import asyncio
import os


def password_auth_options():
    """Require an actual password challenge; none, keys and interactive auth cannot certify it."""
    return {"client_keys": [], "agent_path": None, "preferred_auth": "password",
            "password_auth": True, "kbdint_auth": False, "disable_trivial_auth": True}


def ssh_endpoint(device):
    """Validate shared SSH prerequisites before recording an authentication attempt."""
    address, raw_port = device.get("address"), device.get("port", 22)
    if raw_port is None or raw_port == "":
        raw_port = 22
    if (not isinstance(address, str) or not address.strip()
            or type(raw_port) not in (int, str)):
        raise ValueError("A valid SSH address and port are required")
    try:
        port = int(raw_port)
    except ValueError:
        raise ValueError("A valid SSH address and port are required") from None
    if not 1 <= port <= 65535:
        raise ValueError("A valid SSH address and port are required")
    return address.strip(), port


async def verify(device, candidates, on_attempt=None):
    """Check newest then previous password using pinned SSH host identity.

    Only explicit authentication refusal permits the second attempt. Timeout,
    host-key failure and connection errors are inconclusive, not non-compliance.
    Public-key/agent authentication is disabled so it cannot mask a bad password.
    """
    import asyncssh
    known_hosts = os.environ.get("LM_NW_KNOWN_HOSTS")
    if not known_hosts or os.environ.get("LM_NW_SSH_DEBUG", "").strip():
        return {"status": "ERROR", "message": "A pinned SSH host and disabled SSH debug logging are required"}
    try:
        address, port = ssh_endpoint(device)
    except ValueError as error:
        return {"status": "ERROR", "message": str(error)}
    if not isinstance(candidates, list) or not 1 <= len(candidates) <= 2:
        return {"status": "ERROR", "message": "One or two credential versions required"}
    for candidate in candidates:
        if (not isinstance(candidate, dict) or type(candidate.get("version")) is not int
                or candidate["version"] < 1):
            return {"status": "ERROR", "message": "Invalid credential version"}
        value = candidate.get("credential", {})
        if (not isinstance(value, dict) or not isinstance(value.get("password"), str)
                or not value["password"] or value.get("api_token") or value.get("token")):
            return {"status": "ERROR", "message": "Only SSH login password checks are supported"}
        username = value.get("username") or value.get("user") or device.get("username")
        if not isinstance(username, str) or not username.strip():
            return {"status": "ERROR", "message": "SSH account username required"}
    if len(candidates) == 2 and candidates[0]["version"] <= candidates[1]["version"]:
        return {"status": "ERROR", "message": "Credential versions must be newest first"}
    # Validate every candidate before consuming a real authentication attempt.
    for candidate in candidates:
        value = candidate["credential"]
        username = value.get("username") or value.get("user") or device.get("username")
        connection = None
        try:
            if on_attempt is not None:
                on_attempt()
            connection = await asyncio.wait_for(
                asyncssh.connect(
                    address, port=port,
                    username=username, password=value["password"],
                    known_hosts=known_hosts, login_timeout=10, **password_auth_options()),
                timeout=15)
        except asyncssh.PermissionDenied:
            continue
        except (TimeoutError, OSError, asyncssh.Error):
            return {"status": "ERROR", "message": "SSH check inconclusive; inspect device connectivity and host identity"}
        finally:
            if connection is not None:
                connection.close()
                await connection.wait_closed()
        return {"status": "SUCCESS", "data": {"version": candidate["version"]}}
    return {"status": "ERROR", "message": "Neither credential version authenticated"}
