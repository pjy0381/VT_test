import os
import re
import json
import hashlib
from email import policy
from email.parser import BytesParser
from email.header import decode_header
from html.parser import HTMLParser
from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode
from config import (
    INPUT_DIR,
    OUTPUT_DIR,
    NORMALIZE_WWW_DOMAIN,
    CRITICAL_URL_KEYWORDS,
    URL_WHITELIST_DOMAINS,
    URL_WHITELIST_SUFFIXES,
    LOW_RISK_URL_EXTENSIONS,
    HIGH_RISK_URL_EXTENSIONS,
    PRIVACY_STRICT_URL_COLLECTION,
    SENSITIVE_QUERY_KEYS,
)


class _HrefParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hrefs = []

    def handle_starttag(self, tag, attrs):
        attr_map = dict(attrs)
        for attr in ("href", "src", "action", "data-href"):
            value = attr_map.get(attr)
            if value:
                self.hrefs.append(value.strip())


class MinimalEMLParser:
    URL_PATTERN = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"']+")
    SCHEME_PATTERN = re.compile(r"(?i)\b(?:mailto|tel|sms|ftp|javascript|data|file|cid):[^\s<>\"']+")

    def __init__(self, path):
        self.path = path
        self.msg = self._load()

    def _load(self):
        with open(self.path, "rb") as f:
            return BytesParser(policy=policy.default).parse(f)

    def _decode_header(self, value):
        if not value:
            return ""
        parts = decode_header(str(value))
        decoded = []
        for part, charset in parts:
            if isinstance(part, bytes):
                decoded.append(part.decode(charset or "utf-8", errors="replace"))
            else:
                decoded.append(str(part))
        return "".join(decoded)

    def _decode_bytes(self, payload, charset=None):
        for cs in [charset, "utf-8", "cp949", "euc-kr", "latin1"]:
            if not cs:
                continue
            try:
                return payload.decode(cs, errors="replace")
            except Exception:
                continue
        return payload.decode("utf-8", errors="replace")

    def _extract_body(self):
        text_parts = []
        html_parts = []

        for part in self.msg.walk():
            if part.is_multipart():
                continue
            if part.get_content_disposition() == "attachment":
                continue

            payload = part.get_payload(decode=True)
            if not payload:
                continue

            content = self._decode_bytes(payload, part.get_content_charset())
            ctype = part.get_content_type()
            if ctype == "text/plain":
                text_parts.append(content)
            elif ctype == "text/html":
                html_parts.append(content)

        return "\n".join(text_parts).strip(), "\n".join(html_parts).strip()

    def _normalize_link(self, value):
        if not value:
            return ""
        value = value.strip().replace("hxxp", "http").replace("[.]", ".")
        if value.lower().startswith("www."):
            return "http://" + value
        return value

    def _sanitize_web_url(self, value):
        parsed = urlparse(value)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            return value

        host = parsed.netloc.split("@")[-1]

        if PRIVACY_STRICT_URL_COLLECTION:
            return urlunparse((scheme, host, parsed.path, "", "", ""))

        query_items = parse_qsl(parsed.query, keep_blank_values=True)
        redacted_items = []
        for key, val in query_items:
            lower_key = (key or "").lower()
            if lower_key in SENSITIVE_QUERY_KEYS:
                redacted_items.append((key, "[REDACTED]"))
            else:
                redacted_items.append((key, val))

        sanitized_query = urlencode(redacted_items, doseq=True)
        return urlunparse((scheme, host, parsed.path, "", sanitized_query, ""))

    def _mask_mailto_address(self, normalized):
        target = normalized.split(":", 1)[1] if ":" in normalized else ""
        target = target.split("?", 1)[0]
        if "@" not in target:
            return ""
        local, domain = target.split("@", 1)
        if not domain:
            return ""
        if not local:
            return "***@" + domain
        return local[:1] + "***@" + domain

    def _classify_scheme(self, scheme):
        scheme = (scheme or "").lower()
        if scheme in {"http", "https"}:
            return "web_url", True
        if scheme in {"mailto", "tel", "sms"}:
            return "contact_uri", False
        if scheme in {"javascript", "data", "file"}:
            return "active_uri", False
        if scheme == "cid":
            return "internal_uri", False
        if scheme == "ftp":
            return "transfer_uri", False
        return "unknown", False

    def _is_whitelisted_domain(self, host):
        domain = self._normalize_domain(host)
        if not domain:
            return False
        if domain in URL_WHITELIST_DOMAINS:
            return True
        for suffix in URL_WHITELIST_SUFFIXES:
            if domain.endswith(suffix):
                return True
        return False

    def _get_path_extension(self, parsed):
        path = (parsed.path or "").strip().lower()
        if not path or "." not in path:
            return ""
        segment = path.rsplit("/", 1)[-1]
        if not segment or segment.endswith("."):
            return ""
        return segment.rsplit(".", 1)[-1]

    def _apply_web_url_policy(self, normalized, host, vt_eligible, notes):
        parsed = urlparse(normalized)
        critical = self._is_critical_web_url(normalized)

        ext = self._get_path_extension(parsed)
        is_whitelisted = self._is_whitelisted_domain(host)

        url_risk_tier = "medium"
        if critical:
            url_risk_tier = "high"
            notes.append("critical_path_keyword")

        if ext in HIGH_RISK_URL_EXTENSIONS:
            vt_eligible = True
            url_risk_tier = "high"
            notes.append("high_risk_path_extension")

        # Basic rule: whitelist only applies to low-risk static extensions.
        if is_whitelisted and not critical and ext in LOW_RISK_URL_EXTENSIONS:
            vt_eligible = False
            url_risk_tier = "low"
            notes.append("whitelisted_static_cdn")

        elif ext in LOW_RISK_URL_EXTENSIONS and not critical:
            vt_eligible = False
            url_risk_tier = "low"
            notes.append("low_risk_static_asset")

        return vt_eligible, url_risk_tier

    def _link_risk_notes(self, scheme, normalized):
        notes = []
        lower = (normalized or "").lower()

        if scheme == "mailto":
            target = normalized.split(":", 1)[1] if ":" in normalized else ""
            target = target.split("?", 1)[0]
            if "@" not in target:
                notes.append("malformed_mailto")
            if "?body=" in lower or "?subject=" in lower or "&body=" in lower or "&subject=" in lower:
                notes.append("prefilled_mailto_content")

        if scheme in {"javascript", "data", "file"}:
            notes.append("active_scheme")

        return notes

    def _build_link_item(self, raw):
        normalized = self._normalize_link(raw)
        if not normalized:
            return None

        parsed = urlparse(normalized)
        scheme = parsed.scheme.lower()

        if not scheme and normalized.lower().startswith("www."):
            scheme = "http"
            parsed = urlparse("http://" + normalized)
            normalized = "http://" + normalized
        elif not scheme:
            return None

        if scheme in {"http", "https"}:
            normalized = self._sanitize_web_url(normalized)
            parsed = urlparse(normalized)

        category, vt_eligible = self._classify_scheme(scheme)
        host = parsed.netloc.split("@")[-1].split(":")[0].lower() if parsed.netloc else ""
        address = ""
        if scheme == "mailto" and ":" in normalized:
            address = self._mask_mailto_address(normalized)

        risk_notes = self._link_risk_notes(scheme, normalized)
        url_risk_tier = "unknown"
        if scheme in {"http", "https"}:
            vt_eligible, url_risk_tier = self._apply_web_url_policy(
                normalized=normalized,
                host=host,
                vt_eligible=vt_eligible,
                notes=risk_notes,
            )
        elif scheme in {"mailto", "tel", "sms"}:
            url_risk_tier = "low"
        elif scheme in {"javascript", "data", "file"}:
            url_risk_tier = "high"
        else:
            url_risk_tier = "unknown"

        return {
            # raw는 개인정보 포함 가능성이 있어 저장하지 않고, 정규화된 값만 사용
            "raw": normalized,
            "normalized": normalized,
            "scheme": scheme or "unknown",
            "category": category,
            "vt_eligible": vt_eligible,
            "url_risk_tier": url_risk_tier,
            "host": host,
            "address": address,
            "risk_notes": sorted(set(risk_notes)),
        }

    def _extract_links(self, body_text, html_body):
        candidates = []
        joined = body_text + "\n" + html_body

        candidates.extend(self.URL_PATTERN.findall(joined))
        candidates.extend(self.SCHEME_PATTERN.findall(joined))

        if html_body:
            parser = _HrefParser()
            parser.feed(html_body)
            candidates.extend(parser.hrefs)

        links = []
        seen = set()
        for value in candidates:
            item = self._build_link_item(value)
            if not item:
                continue
            key = item["normalized"]
            if key in seen:
                continue
            seen.add(key)
            links.append(item)

        return links

    def _normalize_domain(self, host):
        value = (host or "").lower().strip()
        if NORMALIZE_WWW_DOMAIN and value.startswith("www."):
            return value[4:]
        return value

    def _is_critical_web_url(self, normalized_url):
        parsed = urlparse(normalized_url or "")
        if parsed.scheme.lower() not in {"http", "https"}:
            return False

        text = f"{parsed.path} {parsed.query} {parsed.fragment}".lower()
        return any(keyword in text for keyword in CRITICAL_URL_KEYWORDS)

    def _build_domain_summary(self, links):
        domains = {}
        critical_urls = []
        critical_seen = set()

        for item in links:
            if item.get("scheme") not in {"http", "https"}:
                continue

            normalized = item.get("normalized", "")
            domain = self._normalize_domain(item.get("host", ""))
            if not domain:
                continue

            entry = domains.setdefault(domain, {"domain": domain, "url_count": 0, "critical_url_count": 0})
            entry["url_count"] += 1

            if self._is_critical_web_url(normalized):
                entry["critical_url_count"] += 1
                if normalized not in critical_seen:
                    critical_seen.add(normalized)
                    critical_urls.append(normalized)

        domain_summary = sorted(domains.values(), key=lambda x: (-x["critical_url_count"], -x["url_count"], x["domain"]))
        domain_list = [item["domain"] for item in domain_summary]
        return domain_list, domain_summary, sorted(critical_urls)

    def _extract_attachments(self):
        items = []
        for part in self.msg.walk():
            if part.is_multipart():
                continue
            if part.get_content_disposition() != "attachment":
                continue

            payload = part.get_payload(decode=True)
            if not payload:
                continue

            filename = self._decode_header(part.get_filename() or "")
            ext = ""
            lower_name = filename.lower()

            if "." in lower_name and not lower_name.endswith("."):
                ext = lower_name.rsplit(".", 1)[1]

            items.append(
                {
                    "name": filename,
                    "extension": ext,
                    "sha256": hashlib.sha256(payload).hexdigest(),
                }
            )

        unique = {}
        for item in items:
            unique[item["sha256"]] = item
        return sorted(unique.values(), key=lambda x: x["sha256"])

    def parse(self):
        subject = self._decode_header(self.msg.get("Subject"))
        body_text, html_body = self._extract_body()
        links = self._extract_links(body_text, html_body)
        attachments = self._extract_attachments()
        file_hashes = [item["sha256"] for item in attachments]
        domains, domain_summary, critical_urls = self._build_domain_summary(links)

        urls = [
            item["normalized"]
            for item in links
            if item["scheme"] in {"http", "https"} and item["vt_eligible"]
        ]
        ip_links = [
            item["normalized"]
            for item in links
            if item["scheme"] in {"http", "https"}
            and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", item.get("host", ""))
        ]

        return {
            "file": os.path.basename(self.path),
            "email_id": os.path.basename(self.path),
            "subject": subject,
            "body_text": body_text,
            "links": links,
            "attachments": attachments,
            "file_hashes": file_hashes,
            "domains": domains,
            "domain_summary": domain_summary,
            "critical_urls": critical_urls,
            "urls": sorted(set(urls)),
            "ip_links": sorted(set(ip_links)),
        }


def main():
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    for root, _, files in os.walk(INPUT_DIR):
        for filename in files:
            if not filename.endswith(".eml"):
                continue

            eml_path = os.path.join(root, filename)
            try:
                data = MinimalEMLParser(eml_path).parse()
                out_path = os.path.join(OUTPUT_DIR, filename + ".json")
                with open(out_path, "w", encoding="utf-8") as fp:
                    json.dump(data, fp, indent=2, ensure_ascii=False)
                print("   [OK]", filename)
            except Exception as e:
                print("   [FAIL]", filename, e)


if __name__ == "__main__":
    main()
