from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from app.core.security import create_access_token
from app.main import app

client = TestClient(app)


def _token(uid="parent-uid-1"):
    return create_access_token(user_id=uid, email="parent@example.com", role="patient", is_verified=True)


def test_delete_account_needs_login():
    assert client.delete("/api/v1/auth/me").status_code == 401


def test_delete_account_removes_the_signed_in_user_only():
    sb = MagicMock()
    with patch("app.services.auth_service.get_supabase", return_value=sb):
        res = client.delete("/api/v1/auth/me", headers={"Authorization": f"Bearer {_token()}"})
    assert res.status_code == 200
    deleted = [c.args[0] for c in sb.table.call_args_list]
    assert deleted == ["refresh_sessions", "auth_tokens", "focus_sound", "profiles", "users"]
    # Every delete is filtered to this user's id, never anyone else's.
    eq_calls = sb.table.return_value.delete.return_value.eq.call_args_list
    assert all(c.args[1] == "parent-uid-1" for c in eq_calls)
    assert [c.args[0] for c in eq_calls][-1] == "id"


def test_smtp_test_endpoint_is_gone():
    assert client.get("/api/v1/auth/smtp-test").status_code in (404, 405)
