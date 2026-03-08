from secureops_compass.engine import assess


def test_assess_returns_expected_keys():
    data = {
        "organization": {"name": "Test Org"},
        "network": {
            "segmented": False,
            "east_west_controls": False,
            "admin_plane_isolated": False,
            "zero_trust_maturity": "initial",
        },
        "identity": {
            "central_idp": False,
            "providers": [],
            "mfa_for_admins": False,
            "quarterly_access_reviews": False,
            "break_glass_protected": False,
        },
        "pam": {
            "jit_access": False,
            "password_vault": False,
            "session_recording": False,
            "separate_admin_accounts": False,
        },
        "unix": {
            "ssh_root_login_disabled": False,
            "password_auth_disabled": False,
            "edr_installed": False,
            "patch_sla_days": 90,
            "sudo_logging": False,
        },
        "devsecops": {
            "sast": False,
            "secret_scanning": False,
            "iac_scanning": False,
            "dependency_scanning": False,
            "exceptions_tracked": False,
        },
        "governance": {
            "risk_register": False,
            "incident_tabletop_last_12_months": False,
            "nist_csf_adopted": False,
        },
    }

    result = assess(data)

    assert "overall_score" in result
    assert "domain_scores" in result
    assert "findings" in result
    assert result["total_findings"] > 0
    assert result["domain_scores"]["network"] < 100
