"""The mailbox behind an email address."""

from __future__ import annotations


def mailbox(email: str) -> str:
    """The address without its +tag, and for Gmail without its dots."""
    local, _, domain = email.strip().lower().partition("@")
    local = local.split("+")[0]
    if domain in ("gmail.com", "googlemail.com"):
        local, domain = local.replace(".", ""), "gmail.com"
    return f"{local}@{domain}"
