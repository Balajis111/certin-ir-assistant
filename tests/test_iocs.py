import iocs

SAMPLE = """
hxxps://acmepay-sso-verify.example[.]net/common/login
acmepay-sso-verify.example[.]net
203.0.113[.]45 and 198.51.100.7
billing-desk[@]invoice-portal.example[.]org
Attachment Invoice_Payment_Pending.htm and run.ps1
MD5 44d88612fea8a8f36de82e1278abb02f
SHA1 3395856ce81f2b7382dee72602f798b642f14140
SHA256 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
"""


def test_extracts_each_type_from_defanged_input():
    found = iocs.extract(SAMPLE)
    assert found["url"] == ["https://acmepay-sso-verify.example.net/common/login"]
    assert found["ipv4"] == ["203.0.113.45", "198.51.100.7"]
    assert found["email"] == ["billing-desk@invoice-portal.example.org"]
    assert found["domain"] == ["acmepay-sso-verify.example.net"]
    assert found["md5"] == ["44d88612fea8a8f36de82e1278abb02f"]
    assert found["sha1"] == ["3395856ce81f2b7382dee72602f798b642f14140"]
    assert found["sha256"] == ["275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"]


def test_file_names_are_not_domains():
    domains = iocs.extract(SAMPLE)["domain"]
    assert "invoice_payment_pending.htm" not in domains
    assert "run.ps1" not in domains


def test_email_domain_not_double_counted():
    assert "invoice-portal.example.org" not in iocs.extract(SAMPLE)["domain"]


def test_duplicates_removed():
    found = iocs.extract("8.8.8.8 8.8.8.8 8[.]8[.]8[.]8")
    assert found["ipv4"] == ["8.8.8.8"]


def test_invalid_ip_ignored():
    assert iocs.extract("999.1.1.1")["ipv4"] == []


def test_defang_uses_ioc_fanger():
    assert iocs.defang("https://evil.example.com/x") == "hXXps://evil[.]example[.]com/x"
    assert iocs.defang("1.2.3.4") == "1[.]2[.]3[.]4"


def test_grouped_output_is_defanged_and_skips_empty_groups():
    groups = {g["type"]: g for g in iocs.grouped_defanged(SAMPLE)}
    assert set(groups) == {"ipv4", "domain", "url", "email", "md5", "sha1", "sha256"}
    assert "203[.]0[.]113[.]45" in groups["ipv4"]["entries"]
    assert all(v.startswith("hXXp") for v in groups["url"]["entries"])
    assert iocs.grouped_defanged("only text here") == []


def test_count_and_empty():
    assert iocs.count(SAMPLE) == 8
    assert iocs.count("") == 0


# ---- defanging IOCs inside free text ----

LISTED = "203.0.113.45\nhxxps://evil-login.example[.]net/x\nbad[@]phish.example.org"


def test_free_text_listed_iocs_are_defanged():
    text = "Blocked 203.0.113.45 and https://evil-login.example.net/x at proxy."
    out = iocs.defang_text(text, LISTED)
    assert "203[.]0[.]113[.]45" in out
    assert "hXXps://evil-login[.]example[.]net/x" in out
    assert out.endswith("at proxy.")


def test_free_text_hosts_of_listed_urls_and_emails_are_defanged():
    out = iocs.defang_text("Sinkholed evil-login.example.net; sender domain phish.example.org",
                           LISTED)
    assert "evil-login[.]example[.]net" in out
    assert "phish[.]example[.]org" in out


def test_free_text_unlisted_own_assets_untouched():
    text = "Reset ciso@acme.example.com on 198.51.100.20"
    assert iocs.defang_text(text, LISTED) == text


def test_free_text_no_partial_ip_match():
    assert iocs.defang_text("Host 203.0.113.4 and 203.0.113.450", "203.0.113.4\n") \
        == "Host 203[.]0[.]113[.]4 and 203.0.113.450"


def test_free_text_already_defanged_is_unchanged():
    text = "Blocked 203[.]0[.]113[.]45"
    assert iocs.defang_text(text, LISTED) == text


def test_free_text_without_iocs_is_unchanged():
    assert iocs.defang_text("Blocked 203.0.113.45", "") == "Blocked 203.0.113.45"
