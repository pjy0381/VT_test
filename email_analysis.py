import os
import json
from config import OUTPUT_DIR
from models import EmailRecord, EmailAnalysisOutput


def determine_categories(urls, file_hashes, has_ip_url):
    categories = []
    if has_ip_url:
        categories.append("ip")
    if file_hashes:
        categories.append("attachment")
    if urls:
        categories.append("url")
    if not categories:
        categories.append("text_only")
    return categories


def load_email_records():
    if not os.path.exists(OUTPUT_DIR):
        raise FileNotFoundError(f"출력 폴더가 존재하지 않습니다: {OUTPUT_DIR}")

    json_files = [f for f in os.listdir(OUTPUT_DIR) if f.endswith('.json')]
    records = []

    for json_file in json_files:
        filepath = os.path.join(OUTPUT_DIR, json_file)
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)

        subject = data.get('subject', "")
        links = data.get('links', [])
        attachments = data.get('attachments', [])

        urls = [
            item.get('normalized')
            for item in links
            if item.get('scheme') in {'http', 'https'} and item.get('vt_eligible')
        ]
        ip_links = [
            item.get('normalized')
            for item in links
            if item.get('scheme') in {'http', 'https'}
            and item.get('host', '').count('.') == 3
            and all(part.isdigit() for part in item.get('host', '').split('.'))
        ]
        if not links:
            urls = data.get('urls', [])
            ip_links = data.get('ip_links', [])

        # Keep backward compatibility with old JSON shape.
        if links and not urls:
            urls = data.get('urls', [])
            ip_links = data.get('ip_links', [])

        file_hashes = data.get('file_hashes', [])
        if not attachments and file_hashes:
            attachments = [{"name": "", "extension": "", "sha256": h} for h in file_hashes]

        has_ip_url = bool(ip_links)
        has_urls = bool(urls)
        has_file_hashes = bool(file_hashes)
        categories = determine_categories(urls, file_hashes, has_ip_url)

        record = EmailRecord(
            filename=data.get('file', json_file),
            email_id=data.get('email_id', json_file),
            subject=subject,
            links=links,
            attachments=attachments,
            urls=urls,
            ip_links=ip_links,
            file_hashes=file_hashes,
            has_urls=has_urls,
            has_file_hashes=has_file_hashes,
            has_ip_url=has_ip_url,
            categories=categories,
            is_text_only=('text_only' in categories),
        )
        records.append(record)

    return records


def summarize_records(records):
    summary = {
        'ip': [],
        'attachment': [],
        'url': [],
        'text_only': []
    }

    for record in records:
        for category in record.categories:
            summary.setdefault(category, []).append(record)

    return summary


def summarize_analysis_results(records, result_field):
    total = 0
    suspicious = 0
    errors = 0
    for record in records:
        results = getattr(record, result_field, {}) or {}
        for result in results.values():
            total += 1
            if result.get('error'):
                errors += 1
            elif result.get('is_suspicious'):
                suspicious += 1
    return total, suspicious, errors


def summarize_result_map(result_map):
    summary = {
        "checked": 0,
        "malicious": 0,
        "suspicious": 0,
        "errors": 0,
        "pending": 0,
        "not_found": 0,
    }

    for value in (result_map or {}).values():
        summary["checked"] += 1
        status = value.get("status", "")
        if status == "pending":
            summary["pending"] += 1
        elif status == "not_found":
            summary["not_found"] += 1
        elif value.get("error"):
            summary["errors"] += 1
        else:
            summary["malicious"] += value.get("malicious", 0)
            summary["suspicious"] += value.get("suspicious", 0)

    return summary


def build_email_output(record):
    url_summary = summarize_result_map(record.url_analysis_results)
    ip_summary = summarize_result_map(record.ip_analysis_results)
    attachment_summary = summarize_result_map(record.attachment_analysis_results)

    total_malicious = (
        url_summary["malicious"]
        + ip_summary["malicious"]
        + attachment_summary["malicious"]
    )
    total_suspicious = (
        url_summary["suspicious"]
        + ip_summary["suspicious"]
        + attachment_summary["suspicious"]
    )
    total_errors = (
        url_summary["errors"]
        + ip_summary["errors"]
        + attachment_summary["errors"]
    )
    total_pending = (
        url_summary["pending"]
        + ip_summary["pending"]
        + attachment_summary["pending"]
    )

    reasons = []
    if total_malicious > 0:
        reasons.append(f"VirusTotal malicious 탐지 합계 {total_malicious}")
    if total_suspicious > 0:
        reasons.append(f"VirusTotal suspicious 탐지 합계 {total_suspicious}")
    total_not_found = (
        url_summary["not_found"]
        + ip_summary["not_found"]
        + attachment_summary["not_found"]
    )

    attachment_values = list((record.attachment_analysis_results or {}).values())
    high_risk_attachment_count = 0
    double_extension_count = 0
    for item in attachment_values:
        risk = item.get("extension_risk", "")
        if risk == "high":
            high_risk_attachment_count += 1
        if item.get("double_extension_pattern"):
            double_extension_count += 1

    if total_errors > 0:
        reasons.append(f"분석 실패/오류 {total_errors}건")
    if total_pending > 0:
        reasons.append(f"분석 대기(queued) {total_pending}건")
    if total_not_found > 0:
        reasons.append(f"VT 미등록 {total_not_found}건 (판정 제외)")
    if high_risk_attachment_count > 0:
        reasons.append(f"고위험 확장자 첨부 {high_risk_attachment_count}건")
    if double_extension_count > 0:
        reasons.append(f"이중 확장자 패턴 {double_extension_count}건")
    if record.has_ip_url:
        reasons.append("IP URL 포함 메일")
    if record.has_urls:
        reasons.append(f"URL {len(record.urls)}개 포함")
    if record.has_file_hashes:
        reasons.append(f"파일 해시 {len(record.file_hashes)}개 포함")
    if record.is_text_only:
        reasons.append("텍스트 전용 메일")

    if total_malicious >= 5:
        verdict, confidence = "malicious", "high"
    elif total_malicious >= 1:
        verdict, confidence = "malicious", "low"
    elif (high_risk_attachment_count + double_extension_count) > 0:
        verdict = "phishing_suspected"
        confidence = "low"
    elif (total_pending + total_errors) > 0 and not record.is_text_only:
        verdict = "inconclusive"
        confidence = "low"
    # not_found 단독은 판정에 영향 없음 → safe로 내려감
    else:
        verdict = "safe"
        confidence = "high" if record.is_text_only else "medium"

    if verdict == "malicious":
        key_evidence = f"malicious {total_malicious}건 탐지"
    elif verdict == "phishing_suspected":
        if total_suspicious > 0:
            key_evidence = f"suspicious {total_suspicious}건 탐지"
        elif double_extension_count > 0:
            key_evidence = f"이중 확장자 패턴 {double_extension_count}건 감지"
        else:
            key_evidence = f"고위험 확장자 첨부 {high_risk_attachment_count}건 포함"
    elif verdict == "inconclusive":
        key_evidence = f"대기/오류 {total_pending + total_errors}건으로 판정 보류"
    else:
        if total_not_found > 0:
            key_evidence = "유의미한 악성/의심 신호 없음 (일부 VT 미등록)"
        else:
            key_evidence = "유의미한 악성/의심 신호 없음"

    evidence = {
        "categories": record.categories,
        "has_urls": record.has_urls,
        "has_ip_url": record.has_ip_url,
        "has_file_hashes": record.has_file_hashes,
        "url_summary": url_summary,
        "ip_summary": ip_summary,
        "attachment_summary": attachment_summary,
        "aggregates": {
            "ioc_total": len(record.urls) + len(record.ip_links) + len(record.file_hashes),
            "checked_total": url_summary["checked"] + ip_summary["checked"] + attachment_summary["checked"],
            "pending_total": total_pending,
            "not_found_total": total_not_found,
            "error_total": total_errors,
            "malicious_total": total_malicious,
            "suspicious_total": total_suspicious,
            "high_risk_attachment_total": high_risk_attachment_count,
            "double_extension_total": double_extension_count,
        },
        "raw_results": {
            "url": record.url_analysis_results,
            "ip": record.ip_analysis_results,
            "attachment": record.attachment_analysis_results,
        },
    }

    return EmailAnalysisOutput(
        filename=record.filename,
        email_id=record.email_id,
        subject=record.subject,
        verdict=verdict,
        confidence=confidence,
        key_evidence=key_evidence,
        reasons=reasons,
        evidence=evidence,
    )
