"""Offline tests for macOS proxy/PAC discovery.

Every macOS-specific input is a fixture rather than a live read, so the logic is
verified on any machine — including one with no proxy configured, which is
exactly the machine you are least able to test the corporate path on.
"""

from __future__ import annotations

import pytest

from xsoar_dev import proxy

TENANT = "https://api-acme.xdr.us.paloaltonetworks.com"

# Real `scutil --proxy` shape from a PAC-managed corporate Mac.
SCUTIL_PAC = """<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
    1 : 169.254/16
    2 : *.corp.example
  }
  FTPPassive : 1
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : http://wpad.corp.example/proxy.pac
}
"""

SCUTIL_STATIC = """<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
  }
  FTPPassive : 1
  HTTPEnable : 1
  HTTPPort : 8080
  HTTPProxy : proxy.corp.example
  HTTPSEnable : 1
  HTTPSPort : 8443
  HTTPSProxy : sproxy.corp.example
}
"""

# The machine this was developed on: exceptions but no proxy at all.
SCUTIL_NONE = """<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
    1 : 169.254/16
  }
  FTPPassive : 1
}
"""

PAC_TEXT = """
function FindProxyForURL(url, host) {
  if (isPlainHostName(host)) return "DIRECT";
  if (dnsDomainIs(host, ".corp.example")) return "DIRECT";
  if (shExpMatch(host, "*.partner.example")) return "PROXY dmz.corp.example:3128";
  return "PROXY egress.corp.example:8080; PROXY egress2.corp.example:8080; DIRECT";
}
"""


class TestParseScutil:
    def test_pac_configuration(self):
        s = proxy.parse_scutil(SCUTIL_PAC)
        assert s.uses_pac
        assert s.pac_url == "http://wpad.corp.example/proxy.pac"
        assert s.exceptions == ["*.local", "169.254/16", "*.corp.example"]
        # A PAC-only setup declares no static endpoints.
        assert (s.http, s.https, s.socks) == (None, None, None)

    def test_static_configuration(self):
        s = proxy.parse_scutil(SCUTIL_STATIC)
        assert not s.uses_pac
        assert s.http == "http://proxy.corp.example:8080"
        assert s.https == "http://sproxy.corp.example:8443"
        assert s.configured

    def test_no_proxy_configured(self):
        s = proxy.parse_scutil(SCUTIL_NONE)
        assert not s.configured
        assert not s.uses_pac
        assert s.exceptions == ["*.local", "169.254/16"]

    def test_enable_flag_off_means_no_proxy(self):
        # A disabled entry still carries host/port; honouring it would route
        # traffic through a proxy the user has explicitly switched off.
        s = proxy.parse_scutil(
            "<dictionary> {\n  HTTPEnable : 0\n  HTTPPort : 8080\n"
            "  HTTPProxy : proxy.corp.example\n}\n"
        )
        assert s.http is None
        assert not s.configured

    def test_pac_url_ignored_when_disabled(self):
        s = proxy.parse_scutil(
            "<dictionary> {\n  ProxyAutoConfigEnable : 0\n"
            "  ProxyAutoConfigURLString : http://wpad/x.pac\n}\n"
        )
        assert s.pac_url is None

    def test_empty_output(self):
        assert not proxy.parse_scutil("").configured


class TestPacExtraction:
    def test_finds_all_proxies_most_frequent_first(self):
        got = proxy.extract_pac_candidates(PAC_TEXT)
        assert "http://egress.corp.example:8080" in got
        assert "http://egress2.corp.example:8080" in got
        assert "http://dmz.corp.example:3128" in got

    def test_socks_and_https_keywords_map_to_schemes(self):
        got = proxy.extract_pac_candidates(
            'return "HTTPS secure.example:443"; return "SOCKS5 socks.example:1080";'
        )
        assert "https://secure.example:443" in got
        assert "socks5://socks.example:1080" in got

    def test_direct_only_pac_yields_nothing(self):
        assert proxy.extract_pac_candidates('function F(u,h){return "DIRECT";}') == []

    def test_frequency_ordering(self):
        # The catch-all appears twice, the special case once.
        text = "PROXY a.example:1; PROXY b.example:2; PROXY b.example:2"
        assert proxy.extract_pac_candidates(text)[0] == "http://b.example:2"


class TestBypass:
    @pytest.mark.parametrize(
        "host,expected",
        [
            ("https://thing.local", True),  # *.local suffix
            ("https://a.corp.example", True),  # *.corp.example suffix
            ("https://169.254.1.9", True),  # abbreviated CIDR 169.254/16
            (TENANT, False),  # the tenant is external
            ("https://corp.example.attacker.com", False),  # suffix must not match mid-name
        ],
    )
    def test_exceptions(self, host, expected):
        s = proxy.parse_scutil(SCUTIL_PAC)
        assert proxy.bypasses_proxy(host, s.exceptions) is expected

    def test_no_proxy_string_conversion(self):
        s = proxy.parse_scutil(SCUTIL_PAC)
        got = proxy._no_proxy_from(s.exceptions)
        assert ".local" in got and ".corp.example" in got


class TestResolve:
    @pytest.fixture(autouse=True)
    def _clear_proxy_env(self, monkeypatch):
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
            monkeypatch.delenv(name, raising=False)
            monkeypatch.delenv(name.lower(), raising=False)

    def test_environment_wins_over_pac(self, monkeypatch):
        monkeypatch.setenv("HTTPS_PROXY", "http://from-env:8080")
        res = proxy.resolve(TENANT, proxy.parse_scutil(SCUTIL_PAC))
        assert res.source == "env"
        assert res.proxy == "http://from-env:8080"
        assert res.certain
        # Probeable even though no PAC was read: the env proxy is itself a
        # candidate, and it is the one most likely to be broken.
        assert res.candidates == ["http://from-env:8080"]

    def test_env_does_not_fetch_the_pac_by_default(self, monkeypatch):
        monkeypatch.setenv("HTTPS_PROXY", "http://from-env:8080")

        def boom(*a, **k):
            raise AssertionError("the PAC must not be fetched unless asked for")

        monkeypatch.setattr(proxy, "fetch_pac", boom)
        monkeypatch.setattr(proxy, "resolve_pac_native", boom)
        assert proxy.resolve(TENANT, proxy.parse_scutil(SCUTIL_PAC)).source == "env"

    def test_all_proxy_is_honoured(self, monkeypatch):
        # The variable the user set in .env — proving it works once exported.
        monkeypatch.setenv("ALL_PROXY", "http://all-proxy:3128")
        assert (
            proxy.resolve(TENANT, proxy.parse_scutil(SCUTIL_NONE)).proxy == "http://all-proxy:3128"
        )

    def test_bypass_beats_pac(self):
        res = proxy.resolve("https://host.corp.example", proxy.parse_scutil(SCUTIL_PAC))
        assert res.source == "bypass"
        assert res.proxy is None

    def test_static_system_proxy(self):
        res = proxy.resolve(TENANT, proxy.parse_scutil(SCUTIL_STATIC))
        assert res.source == "system"
        assert res.proxy == "http://sproxy.corp.example:8443"  # https preferred
        assert res.certain
        # Both endpoints are worth probing; the preferred one leads.
        assert res.candidates == [
            "http://sproxy.corp.example:8443",
            "http://proxy.corp.example:8080",
        ]

    def test_nothing_configured(self):
        res = proxy.resolve(TENANT, proxy.parse_scutil(SCUTIL_NONE))
        assert res.source == "none"
        assert res.proxy is None

    def test_pac_guess_is_marked_uncertain(self, monkeypatch):
        monkeypatch.setattr(proxy, "resolve_pac_native", lambda *a: [])
        monkeypatch.setattr(proxy, "fetch_pac", lambda *a, **k: PAC_TEXT)
        res = proxy.resolve(TENANT, proxy.parse_scutil(SCUTIL_PAC))
        assert res.source == "pac-guess"
        assert not res.certain  # must not be presented as settled
        assert len(res.candidates) == 3

    def test_native_resolution_is_certain(self, monkeypatch):
        monkeypatch.setattr(proxy, "resolve_pac_native", lambda *a: ["http://real:8080"])
        res = proxy.resolve(TENANT, proxy.parse_scutil(SCUTIL_PAC))
        assert res.source == "pac"
        assert res.certain

    def test_unreachable_pac_degrades_gracefully(self, monkeypatch):
        monkeypatch.setattr(proxy, "resolve_pac_native", lambda *a: [])

        def boom(*a, **k):
            raise OSError("wpad.corp.example not resolvable")

        monkeypatch.setattr(proxy, "fetch_pac", boom)
        res = proxy.resolve(TENANT, proxy.parse_scutil(SCUTIL_PAC))
        assert res.source == "none"
        assert "could not be fetched" in res.note


class TestCandidateDiscovery:
    """`--probe` must be able to test proxies other than the winning one.

    The failure this exists for: an exported HTTPS_PROXY short-circuits
    resolution, so the PAC is never read, so probing has nothing to compare
    against — including when the exported proxy is the one that is broken.
    """

    @pytest.fixture(autouse=True)
    def _clear_proxy_env(self, monkeypatch):
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
            monkeypatch.delenv(name, raising=False)
            monkeypatch.delenv(name.lower(), raising=False)

    @pytest.fixture
    def _pac_available(self, monkeypatch):
        monkeypatch.setattr(proxy, "resolve_pac_native", lambda *a: [])
        monkeypatch.setattr(proxy, "fetch_pac", lambda *a, **k: PAC_TEXT)

    def test_env_gains_pac_alternatives_when_asked(self, monkeypatch, _pac_available):
        monkeypatch.setenv("HTTPS_PROXY", "http://from-env:8080")
        res = proxy.resolve(TENANT, proxy.parse_scutil(SCUTIL_PAC), discover_candidates=True)
        assert res.source == "env"  # still what the environment will actually use
        assert res.proxy == "http://from-env:8080"
        assert res.candidates[0] == "http://from-env:8080"  # probed first
        assert "http://egress.corp.example:8080" in res.candidates
        assert "other candidate" in res.note

    def test_env_proxy_is_not_duplicated_when_the_pac_also_names_it(
        self, monkeypatch, _pac_available
    ):
        monkeypatch.setenv("HTTPS_PROXY", "http://egress.corp.example:8080")
        res = proxy.resolve(TENANT, proxy.parse_scutil(SCUTIL_PAC), discover_candidates=True)
        assert res.candidates.count("http://egress.corp.example:8080") == 1

    def test_note_stays_quiet_when_the_pac_adds_nothing(self, monkeypatch):
        monkeypatch.setenv("HTTPS_PROXY", "http://from-env:8080")
        res = proxy.resolve(TENANT, proxy.parse_scutil(SCUTIL_NONE), discover_candidates=True)
        assert res.candidates == ["http://from-env:8080"]
        assert res.note == "already set in the environment; nothing to change"

    def test_unfetchable_pac_leaves_the_env_answer_intact(self, monkeypatch):
        monkeypatch.setenv("HTTPS_PROXY", "http://from-env:8080")
        monkeypatch.setattr(proxy, "resolve_pac_native", lambda *a: [])

        def boom(*a, **k):
            raise OSError("wpad.corp.example not resolvable")

        monkeypatch.setattr(proxy, "fetch_pac", boom)
        res = proxy.resolve(TENANT, proxy.parse_scutil(SCUTIL_PAC), discover_candidates=True)
        assert res.proxy == "http://from-env:8080"
        assert res.candidates == ["http://from-env:8080"]

    def test_pac_candidates_prefers_real_evaluation(self, monkeypatch):
        monkeypatch.setattr(proxy, "resolve_pac_native", lambda *a: ["http://real:8080"])
        got = proxy.pac_candidates(proxy.parse_scutil(SCUTIL_PAC), TENANT)
        assert got == ["http://real:8080"]

    def test_pac_candidates_empty_without_a_pac(self):
        assert proxy.pac_candidates(proxy.parse_scutil(SCUTIL_NONE), TENANT) == []


class TestTenantUrlWarning:
    """The base_url typo that presents as a proxy fault."""

    def test_missing_tenant_segment_is_flagged(self):
        warning = proxy.tenant_url_warning("https://api.xdr.us.paloaltonetworks.com")
        assert warning is not None
        assert "tenant name is missing" in warning

    @pytest.mark.parametrize(
        "url",
        [
            TENANT,
            "https://api-acme.crtx.eu.paloaltonetworks.com",  # XSOAR 8
            "https://api-acme.xdr.us.paloaltonetworks.com/public_api/v1",
        ],
    )
    def test_valid_tenant_hosts_pass(self, url):
        assert proxy.tenant_url_warning(url) is None

    def test_non_cortex_hosts_are_not_second_guessed(self):
        # Self-hosted XSOAR 6 and lab instances are legitimately any hostname.
        assert proxy.tenant_url_warning("https://xsoar.internal.example") is None

    def test_bare_api_prefix_is_still_wrong(self):
        assert proxy.tenant_url_warning("https://api-.xdr.us.paloaltonetworks.com") is not None


class TestDotenvDetection:
    """The user's actual bug: ALL_PROXY set in .env, which nothing reads."""

    def test_reports_proxy_vars_not_in_environment(self, tmp_path, monkeypatch):
        monkeypatch.delenv("ALL_PROXY", raising=False)
        monkeypatch.delenv("all_proxy", raising=False)
        env_file = tmp_path / ".env"
        env_file.write_text(
            "# corporate egress\n"
            "ALL_PROXY=http://egress.corp.example:8080\n"
            "NO_PROXY=.local\n"
            "SOME_OTHER=ignored\n"
        )
        found = proxy.dotenv_proxy_vars(str(env_file))
        assert found == {"ALL_PROXY": "http://egress.corp.example:8080", "NO_PROXY": ".local"}

    def test_silent_once_actually_exported(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ALL_PROXY", "http://egress.corp.example:8080")
        env_file = tmp_path / ".env"
        env_file.write_text("ALL_PROXY=http://egress.corp.example:8080\n")
        assert proxy.dotenv_proxy_vars(str(env_file)) == {}

    def test_handles_export_prefix_and_quotes(self, tmp_path, monkeypatch):
        monkeypatch.delenv("HTTPS_PROXY", raising=False)
        env_file = tmp_path / ".env"
        env_file.write_text('export HTTPS_PROXY="http://p.example:3128"\n')
        assert proxy.dotenv_proxy_vars(str(env_file)) == {"HTTPS_PROXY": "http://p.example:3128"}

    def test_missing_file_is_not_an_error(self, tmp_path):
        assert proxy.dotenv_proxy_vars(str(tmp_path / "nope.env")) == {}


class TestExports:
    def test_renders_both_cases_and_no_proxy(self):
        lines = proxy.render_exports("http://p:8080", ".local,.corp.example")
        assert "export HTTPS_PROXY=http://p:8080" in lines
        assert "export https_proxy=http://p:8080" in lines  # curl only reads lowercase
        assert "export NO_PROXY=.local,.corp.example" in lines

    def test_no_proxy_means_no_lines(self):
        assert proxy.render_exports(None) == []

    def test_apply_to_environ_is_scoped_to_the_mapping(self):
        env: dict[str, str] = {}
        proxy.apply_to_environ("http://p:8080", ".local", env)
        assert env["HTTPS_PROXY"] == "http://p:8080"
        assert env["no_proxy"] == ".local"
