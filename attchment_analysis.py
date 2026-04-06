import requests
import time
from config import (
    VIRUSTOTAL_API_KEY,
    VT_RATE_LIMIT_DELAY_SECONDS,
    ATTACHMENT_EXTENSION_POLICY,
)
from report import (
    print_attachment_item_start,
    print_attachment_item_result,
    print_attachment_item_error,
)


def _extension_risk(extension):
    ext = (extension or "").lower().strip().lstrip(".")
    if not ext:
        ext = "unknown"
    if ext in ATTACHMENT_EXTENSION_POLICY["high"]:
        return "high"
    if ext in ATTACHMENT_EXTENSION_POLICY["medium"]:
        return "medium"
    if ext in ATTACHMENT_EXTENSION_POLICY["low"]:
        return "low"
    return "unknown"


def _has_double_extension_pattern(filename):
    name = (filename or "").lower().strip()
    parts = [p for p in name.split(".") if p]
    if len(parts) < 3:
        return False

    final_ext = parts[-1]
    prev_ext = parts[-2]
    doc_like = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv"}
    exec_like = ATTACHMENT_EXTENSION_POLICY["high"]
    return prev_ext in doc_like and final_ext in exec_like


def analyze_attachments(record):
    """EmailRecord의 파일 해시를 VirusTotal API로 분석"""
    attachments = getattr(record, "attachments", None) or []
    if not attachments and record.file_hashes:
        attachments = [{"name": "", "extension": "", "sha256": h} for h in record.file_hashes]

    if not attachments:
        return

    headers = {
        "accept": "application/json",
        "x-apikey": VIRUSTOTAL_API_KEY
    }

    results = {}
    for item in attachments:
        file_hash = item.get("sha256", "")
        file_name = item.get("name", "")
        extension = item.get("extension", "")
        extension_risk = _extension_risk(extension)
        double_extension = _has_double_extension_pattern(file_name)

        display_name = file_name or file_hash
        print_attachment_item_start(display_name)

        if not file_hash:
            results[display_name] = {
                "status": "error",
                "error": "첨부 SHA256 누락",
                "name": file_name,
                "extension": extension,
                "extension_risk": extension_risk,
                "double_extension_pattern": double_extension,
            }
            print_attachment_item_error("첨부 SHA256 누락")
            continue

        try:
            # VirusTotal 파일 조회
            file_url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
            response = requests.get(file_url, headers=headers)

            if response.status_code == 200:
                data = response.json()
                attributes = data['data']['attributes']

                last_analysis_stats = attributes.get('last_analysis_stats', {})
                malicious = last_analysis_stats.get('malicious', 0)
                undetected = last_analysis_stats.get('undetected', 0)
                harmless = last_analysis_stats.get('harmless', 0)
                suspicious = last_analysis_stats.get('suspicious', 0)

                results[file_hash] = {
                    'status': 'completed',
                    'hash': file_hash,
                    'name': file_name,
                    'extension': extension,
                    'extension_risk': extension_risk,
                    'double_extension_pattern': double_extension,
                    'malicious': malicious,
                    'undetected': undetected,
                    'harmless': harmless,
                    'suspicious': suspicious,
                    'is_suspicious': malicious > 0 or suspicious > 0
                }
                print_attachment_item_result(malicious, suspicious)
            elif response.status_code == 404:
                results[file_hash] = {
                    'status': 'not_found',
                    'hash': file_hash,
                    'name': file_name,
                    'extension': extension,
                    'extension_risk': extension_risk,
                    'double_extension_pattern': double_extension,
                }
                print_attachment_item_error('VT에 등록되지 않은 파일 (not_found)')
            else:
                message = f'API 요청 실패: {response.status_code}'
                results[file_hash] = {
                    'status': 'error',
                    'error': message,
                    'hash': file_hash,
                    'name': file_name,
                    'extension': extension,
                    'extension_risk': extension_risk,
                    'double_extension_pattern': double_extension,
                }
                print_attachment_item_error(message)

            time.sleep(VT_RATE_LIMIT_DELAY_SECONDS)

        except Exception as e:
            message = str(e)
            results[file_hash] = {
                'status': 'error',
                'error': message,
                'hash': file_hash,
                'name': file_name,
                'extension': extension,
                'extension_risk': extension_risk,
                'double_extension_pattern': double_extension,
            }
            print_attachment_item_error(message)

    record.attachment_analysis_results = results
    return results
