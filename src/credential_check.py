"""Bounded password-only SSH checks; never apply device configuration."""
import asyncio
import os


async def verify(device, candidates):
    """Check newest then previous password using pinned SSH host identity.

    Only explicit authentication refusal permits the second attempt. Timeout,
    host-key failure and connection errors are inconclusive, not non-compliance.
    Public-key/agent authentication is disabled so it cannot mask a bad password.
    """
    import asyncssh
    known_hosts = os.environ.get("LM_NW_KNOWN_HOSTS")
    if not known_hosts:
        return {"status": "ERROR", "message": "Configure LM_NW_KNOWN_HOSTS before credential checks"}
    if not isinstance(candidates, list) or not 1 <= len(candidates) <= 2:
        return {"status": "ERROR", "message": "One or two credential versions required"}
    for candidate in candidates:
        if not isinstance(candidate, dict) or not isinstance(candidate.get("version"), int):
            return {"status": "ERROR", "message": "Invalid credential version"}
        value = candidate.get("credential", {})
        if (not isinstance(value, dict) or not isinstance(value.get("password"), str)
                or not value["password"] or value.get("api_token") or value.get("token")):
            return {"status": "ERROR", "message": "Only SSH login password checks are supported"}
        username = value.get("username") or value.get("user") or device.get("username")
        if not username:
            return {"status": "ERROR", "message": "SSH account username required"}
        connection = None
        try:
            connection = await asyncio.wait_for(
                asyncssh.connect(
                    device["address"], port=int(device.get("port") or 22),
                    username=username, password=value["password"],
                    known_hosts=known_hosts, client_keys=[], agent_path=None,
                    preferred_auth="password", login_timeout=10),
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
