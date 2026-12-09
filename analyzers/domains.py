"""Group hostnames by the organization that registered them (no network lookups).

"news.example.com" and "bounces.example.com" belong to the same owner as "example.com",
so comparing exact hostnames produces false alarms. This module reduces a hostname to its
registrable domain using a small built-in suffix list. It is not the full Public Suffix
List; unknown multi-part suffixes fall back to the last two labels.
"""
from __future__ import annotations
import ipaddress

# Country-code second-level suffixes where names are registered one level down.
MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "me.uk", "net.uk", "nhs.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "co.nz", "org.nz", "govt.nz",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "co.kr", "or.kr", "go.kr",
    "com.br", "net.br", "gov.br", "com.mx", "gob.mx", "com.ar", "com.co", "com.pe",
    "com.cn", "net.cn", "gov.cn", "com.hk", "com.tw", "com.sg", "gov.sg", "edu.sg",
    "com.my", "gov.my", "com.ph", "gov.ph", "edu.ph", "co.id", "go.id", "co.th", "go.th",
    "com.vn", "co.in", "net.in", "org.in", "gov.in", "ac.in", "com.pk", "gov.pk",
    "com.tr", "gov.tr", "co.il", "org.il", "com.sa", "gov.sa", "com.eg", "com.ng",
    "co.za", "gov.za", "org.za", "co.ke", "com.ua",
}

# Shared hosting platforms: each subdomain is a separate customer, so
# "bank-login.vercel.app" must NOT count as the same owner as "my-app.vercel.app".
SHARED_HOSTING_SUFFIXES = {
    "vercel.app", "netlify.app", "github.io", "gitlab.io", "pages.dev", "workers.dev",
    "web.app", "firebaseapp.com", "appspot.com", "herokuapp.com", "onrender.com",
    "azurewebsites.net", "cloudfront.net", "blogspot.com", "wixsite.com", "weebly.com",
    "glitch.me", "ngrok.io", "ngrok-free.app", "repl.co", "replit.app", "square.site",
    "myshopify.com", "wordpress.com", "sharepoint.com", "s3.amazonaws.com",
}


def organizational_domain(host: str) -> str:
    """Return the registrable domain for host, e.g. "a.b.example.co.uk" -> "example.co.uk"."""
    host = (host or "").strip().rstrip(".").lower()
    if not host:
        return ""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return host
    except ValueError:
        pass
    labels = host.split(".")
    for size in (3, 2):
        suffix = ".".join(labels[-size:])
        if len(labels) > size and (suffix in SHARED_HOSTING_SUFFIXES or suffix in MULTI_PART_SUFFIXES):
            return ".".join(labels[-(size + 1):])
    return ".".join(labels[-2:])


def same_organization(first: str, second: str) -> bool:
    first_org, second_org = organizational_domain(first), organizational_domain(second)
    return bool(first_org) and first_org == second_org
