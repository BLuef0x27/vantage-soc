from app.redaction import redact_doc, redact_text


def test_masks_aws_access_key():
    out = redact_text("token=AKIAIOSFODNN7EXAMPLE end")
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "[REDACTED:aws_access_key_id]" in out


def test_masks_bearer_and_jwt():
    assert "[REDACTED:bearer_token]" in redact_text("Authorization: Bearer abcdef123456")
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    assert "[REDACTED:jwt]" in redact_text(jwt)


def test_leaves_benign_text_untouched():
    assert redact_text("GetObject from us-west-2") == "GetObject from us-west-2"


def test_field_rule_masks_wholesale():
    doc = {"a": {"secret": "whatever-value"}, "b": "keep"}
    out = redact_doc(doc, drop_fields={"a.secret"})
    assert out["a"]["secret"] == "[REDACTED:field]"
    assert out["b"] == "keep"


def test_recurses_into_nested_strings():
    doc = {"userAgent": "aws-cli token=AKIAIOSFODNN7EXAMPLE"}
    out = redact_doc(doc)
    assert "AKIAIOSFODNN7EXAMPLE" not in out["userAgent"]
