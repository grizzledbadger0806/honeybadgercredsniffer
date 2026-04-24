"""
AD CS misconfiguration checks.
References: https://posts.specterops.io/certified-pre-owned-d95910965cd2
"""


async def analyze_adcs(data):
    templates = data.get("certtemplates.json", {}).get("data", [])
    cas = data.get("enterprisecas.json", {}).get("data", [])

    for t in templates:
        p = t.get("Properties", {})
        name = p.get("name", "unknown")
        oid  = t.get("ObjectIdentifier", "")

        # ---- ESC1: Enrollee supplies SAN + no manager approval + CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT ----
        if p.get("enrolleesuppliessubject") and not p.get("requiresmanagerapproval"):
            yield {
                "severity": "critical",
                "type": "adcs",
                "title": "ESC1 — Enrollee-Supplied Subject Alternative Name",
                "template": name,
                "detail": (
                    "Template allows enrollees to supply a Subject Alternative Name. "
                    "Any user with Enroll rights can request a cert for any identity, including Domain Admins."
                ),
            }

        # ---- ESC2: Any-purpose EKU or no EKU (certificate usable for anything) ----
        ekus = p.get("effectiveekus") or p.get("ekus") or []
        any_purpose = "2.5.29.37.0" in ekus  # anyExtendedKeyUsage OID
        no_eku = len(ekus) == 0 and p.get("subjectaltnamerequireupn") is not True
        if any_purpose or no_eku:
            yield {
                "severity": "high",
                "type": "adcs",
                "title": "ESC2 — Any-Purpose or No EKU Certificate Template",
                "template": name,
                "detail": (
                    "Template has no EKU restriction or grants any-purpose usage. "
                    "Certificate can be used for client authentication as any identity."
                ),
            }

        # ---- ESC3: Enrollment Agent template (Certificate Request Agent EKU) ----
        ENROLLMENT_AGENT_OID = "1.3.6.1.4.1.311.20.2.1"
        if ENROLLMENT_AGENT_OID in ekus:
            yield {
                "severity": "high",
                "type": "adcs",
                "title": "ESC3 — Enrollment Agent Template",
                "template": name,
                "detail": (
                    "Template grants Certificate Request Agent EKU. "
                    "Can be used to enroll certificates on behalf of other users."
                ),
            }

        # ---- ESC4: Write permissions on template (via ACEs) ----
        dangerous_rights = {"GenericWrite", "WriteProperty", "WriteDacl", "WriteOwner", "GenericAll"}
        for ace in t.get("Aces", []):
            right = ace.get("RightName", "")
            principal = ace.get("PrincipalSID", "")
            # Skip well-known admin SIDs (Enterprise Admins, Domain Admins, etc.)
            if right in dangerous_rights and not _is_admin_sid(principal):
                yield {
                    "severity": "high",
                    "type": "adcs",
                    "title": "ESC4 — Writable Certificate Template ACL",
                    "template": name,
                    "detail": (
                        f"Principal {principal} has {right} rights on this template. "
                        "They can modify template settings to introduce ESC1/ESC2 conditions."
                    ),
                }
                break  # one finding per template

    # ---- ESC6: CA has EDITF_ATTRIBUTESUBJECTALTNAME2 flag ----
    for ca in cas:
        p = ca.get("Properties", {})
        if p.get("editf_attributesubjectaltname2"):
            yield {
                "severity": "critical",
                "type": "adcs",
                "title": "ESC6 — CA Allows SAN in All Requests",
                "template": p.get("name", "unknown CA"),
                "detail": (
                    "The Certificate Authority has EDITF_ATTRIBUTESUBJECTALTNAME2 enabled. "
                    "Any user with Enroll rights on any template can request a cert for any SAN, "
                    "including Domain Admins."
                ),
            }

        # ---- ESC8: CA web enrollment enabled (NTLM relay target) ----
        if p.get("webenrollmentenabled") or p.get("catype") == "EnterpriseCA" and p.get("httpuri"):
            yield {
                "severity": "high",
                "type": "adcs",
                "title": "ESC8 — CA Web Enrollment Enabled (NTLM Relay Target)",
                "template": p.get("name", "unknown CA"),
                "detail": (
                    "Web enrollment is enabled on this CA. "
                    "An NTLM relay attack against the /certsrv/ endpoint can yield a certificate "
                    "for any relayed identity."
                ),
            }


def _is_admin_sid(sid: str) -> bool:
    """Return True for well-known privileged SIDs that shouldn't trigger ESC4."""
    ADMIN_SUFFIXES = ("-512", "-519", "-516", "-544", "S-1-5-18", "S-1-5-32-544")
    return any(sid.endswith(s) for s in ADMIN_SUFFIXES)
