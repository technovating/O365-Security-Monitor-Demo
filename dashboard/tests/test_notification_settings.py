import pytest

from dashboard import notification_settings


@pytest.fixture()
def settings_path(tmp_path, monkeypatch):
    """Points the module at a throwaway file for the duration of the test --
    never the real dashboard/notification_settings.json on disk."""
    path = tmp_path / "notification_settings.json"
    monkeypatch.setattr(notification_settings, "SETTINGS_PATH", path)
    return path


def test_get_returns_defaults_when_no_file_exists(settings_path):
    settings = notification_settings.get_notification_settings()
    assert settings.phone_number is None
    assert settings.consented is False
    assert settings.updated_at is None


def test_save_then_get_round_trips(settings_path):
    saved = notification_settings.save_notification_settings("+15551234567", True)
    assert saved.phone_number == "+15551234567"
    assert saved.consented is True
    assert saved.updated_at is not None

    reloaded = notification_settings.get_notification_settings()
    assert reloaded.phone_number == "+15551234567"
    assert reloaded.consented is True
    assert reloaded.updated_at == saved.updated_at


def test_save_strips_surrounding_whitespace(settings_path):
    saved = notification_settings.save_notification_settings("  +15551234567  ", False)
    assert saved.phone_number == "+15551234567"


@pytest.mark.parametrize(
    "bad_number",
    [
        "5551234567",  # missing '+'
        "+1555123",  # too short
        "+0155512345",  # can't start with 0 after '+'
        "not-a-number",
        "",
    ],
)
def test_save_rejects_invalid_phone_numbers(settings_path, bad_number):
    with pytest.raises(notification_settings.InvalidPhoneNumber):
        notification_settings.save_notification_settings(bad_number, True)

    # Rejected input must never land on disk.
    assert not settings_path.exists()


def test_get_falls_back_to_defaults_on_corrupt_file(settings_path):
    settings_path.write_text("{not valid json", encoding="utf-8")
    settings = notification_settings.get_notification_settings()
    assert settings.phone_number is None
    assert settings.consented is False
