"""Startup wordmark banner (ioc_enrich.banner)."""
from ioc_enrich import banner
from ioc_enrich.banner import print_banner


def test_banner_shows_name_on_stderr(capsys):
    print_banner()
    captured = capsys.readouterr()
    assert "ioc-enrich" in captured.err
    assert captured.out == ""


def test_banner_fallback_is_safe(capsys, monkeypatch):
    monkeypatch.setattr(banner, "_can_encode_block", lambda console: False)
    print_banner()
    assert "ioc-enrich" in capsys.readouterr().err
