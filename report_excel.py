import os
from datetime import datetime
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment


def _safe_text(value):
    if value is None:
        return ""
    return str(value)


def _join_list(values, sep=" | "):
    if not values:
        return ""
    return sep.join(_safe_text(v) for v in values)


def _verdict_fill(verdict):
    mapping = {
        "악성": "FFC7CE",
        "피싱 의심": "FFF3CD",
        "판정 보류": "DDEBF7",
        "안전": "E2F0D9",
    }
    return PatternFill(fill_type="solid", start_color=mapping.get(verdict, "FFFFFF"), end_color=mapping.get(verdict, "FFFFFF"))


def _auto_fit(ws, max_width=70):
    for col in ws.columns:
        max_len = 0
        col_letter = col[0].column_letter
        for cell in col:
            value = "" if cell.value is None else str(cell.value)
            if len(value) > max_len:
                max_len = len(value)
        ws.column_dimensions[col_letter].width = min(max_len + 2, max_width)


def _append_headers(ws, headers):
    ws.append(headers)
    for cell in ws[1]:
        cell.font = Font(bold=True)
        cell.fill = PatternFill(fill_type="solid", start_color="D9E1F2", end_color="D9E1F2")


def _status_reason(item):
    status = _status_kr((item or {}).get("status", ""))
    error = _safe_text((item or {}).get("error", ""))
    if error:
        return f"{status}: {error}" if status else error
    return status


def _verdict_kr(verdict):
    mapping = {
        "malicious": "악성",
        "phishing_suspected": "피싱 의심",
        "inconclusive": "판정 보류",
        "safe": "안전",
    }
    return mapping.get(_safe_text(verdict), _safe_text(verdict))


def _confidence_kr(confidence):
    mapping = {
        "high": "높음",
        "medium": "중간",
        "low": "낮음",
    }
    return mapping.get(_safe_text(confidence), _safe_text(confidence))


def _status_kr(status):
    mapping = {
        "completed": "완료",
        "pending": "대기",
        "error": "오류",
        "not_found": "미등록",
    }
    return mapping.get(_safe_text(status), _safe_text(status))


def _ioc_type_kr(ioc_type):
    mapping = {
        "url": "URL",
        "ip_url": "IP URL",
        "attachment": "첨부파일",
    }
    return mapping.get(_safe_text(ioc_type), _safe_text(ioc_type))


def _extension_risk_kr(value):
    mapping = {
        "high": "높음",
        "medium": "중간",
        "low": "낮음",
        "unknown": "알수없음",
    }
    return mapping.get(_safe_text(value), _safe_text(value))


def _bool_kr(value):
    if isinstance(value, bool):
        return "의심" if value else "정상"
    s = _safe_text(value).lower()
    if s == "true":
        return "의심"
    if s == "false":
        return "정상"
    return _safe_text(value)


def _to_int(value):
    try:
        return int(value)
    except Exception:
        return 0


def export_outputs_to_excel(outputs, output_dir):
    os.makedirs(output_dir, exist_ok=True)

    wb = Workbook()
    ws_summary = wb.active
    ws_summary.title = "요약"
    ws_detail = wb.create_sheet("메일상세")
    ws_ioc = wb.create_sheet("IOC근거")
    ws_url = wb.create_sheet("URL결과")
    ws_ip = wb.create_sheet("IP결과")
    ws_attachment = wb.create_sheet("첨부결과")

    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    summary_headers = ["보고서생성시각", "총건수", "악성", "피싱 의심", "판정 보류", "안전"]
    _append_headers(ws_summary, summary_headers)

    malicious_count = sum(1 for o in outputs if o.verdict == "malicious")
    phishing_count = sum(1 for o in outputs if o.verdict == "phishing_suspected")
    inconclusive_count = sum(1 for o in outputs if o.verdict == "inconclusive")
    safe_count = sum(1 for o in outputs if o.verdict == "safe")

    ws_summary.append([
        generated_at,
        len(outputs),
        malicious_count,
        phishing_count,
        inconclusive_count,
        safe_count,
    ])

    detail_headers = [
        "판정",
        "이메일ID",
        "제목",
        "신뢰도",
        "핵심근거",
        "근거목록",
        "카테고리",
        "IOC총개수",
        "조회개수",
        "악성탐지합계",
        "의심탐지합계",
        "대기개수",
        "오류개수",
        "미등록개수",
        "고위험첨부개수",
        "이중확장자개수",
    ]
    _append_headers(ws_detail, detail_headers)

    ioc_headers = [
        "악성",
        "의심",
        "이메일ID",
        "IOC유형",
        "IOC값",
        "상태",
        "의심여부",
        "오류",
        "근거",
    ]
    _append_headers(ws_ioc, ioc_headers)

    url_headers = [
        "이메일ID",
        "URL",
        "상태",
        "악성",
        "의심",
        "미탐지",
        "정상",
        "의심여부",
        "오류",
    ]
    _append_headers(ws_url, url_headers)

    ip_headers = [
        "이메일ID",
        "IP URL",
        "상태",
        "악성",
        "의심",
        "미탐지",
        "정상",
        "의심여부",
        "오류",
    ]
    _append_headers(ws_ip, ip_headers)

    attachment_headers = [
        "이메일ID",
        "첨부해시",
        "첨부파일명",
        "확장자",
        "확장자위험도",
        "이중확장자패턴",
        "상태",
        "악성",
        "의심",
        "미탐지",
        "정상",
        "의심여부",
        "오류",
    ]
    _append_headers(ws_attachment, attachment_headers)

    for out in outputs:
        evidence = out.evidence or {}
        aggregates = evidence.get("aggregates", {}) or {}
        raw_results = evidence.get("raw_results", {}) or {}
        url_results = raw_results.get("url", {}) or {}
        ip_results = raw_results.get("ip", {}) or {}
        attachment_results = raw_results.get("attachment", {}) or {}

        row = [
            _verdict_kr(out.verdict),
            out.email_id,
            out.subject,
            _confidence_kr(out.confidence),
            out.key_evidence,
            _join_list(out.reasons),
            _join_list(evidence.get("categories", [])),
            aggregates.get("ioc_total", ""),
            aggregates.get("checked_total", ""),
            aggregates.get("malicious_total", ""),
            aggregates.get("suspicious_total", ""),
            aggregates.get("pending_total", ""),
            aggregates.get("error_total", ""),
            aggregates.get("not_found_total", ""),
            aggregates.get("high_risk_attachment_total", ""),
            aggregates.get("double_extension_total", ""),
        ]
        ws_detail.append(row)

        for target, item in url_results.items():
            ws_ioc.append([
                item.get("malicious", ""),
                item.get("suspicious", ""),
                out.email_id,
                _ioc_type_kr("url"),
                target,
                _status_kr(item.get("status", "")),
                _bool_kr(item.get("is_suspicious", "")),
                _safe_text(item.get("error", "")),
                _status_reason(item),
            ])

            ws_url.append([
                out.email_id,
                target,
                _status_kr(item.get("status", "")),
                item.get("malicious", ""),
                item.get("suspicious", ""),
                item.get("undetected", ""),
                item.get("harmless", ""),
                _bool_kr(item.get("is_suspicious", "")),
                _safe_text(item.get("error", "")),
            ])

        for target, item in ip_results.items():
            ws_ioc.append([
                item.get("malicious", ""),
                item.get("suspicious", ""),
                out.email_id,
                _ioc_type_kr("ip_url"),
                target,
                _status_kr(item.get("status", "")),
                _bool_kr(item.get("is_suspicious", "")),
                _safe_text(item.get("error", "")),
                _status_reason(item),
            ])

            ws_ip.append([
                out.email_id,
                target,
                _status_kr(item.get("status", "")),
                item.get("malicious", ""),
                item.get("suspicious", ""),
                item.get("undetected", ""),
                item.get("harmless", ""),
                _bool_kr(item.get("is_suspicious", "")),
                _safe_text(item.get("error", "")),
            ])

        for target, item in attachment_results.items():
            ws_ioc.append([
                item.get("malicious", ""),
                item.get("suspicious", ""),
                out.email_id,
                _ioc_type_kr("attachment"),
                target,
                _status_kr(item.get("status", "")),
                _bool_kr(item.get("is_suspicious", "")),
                _safe_text(item.get("error", "")),
                _status_reason(item),
            ])

            ws_attachment.append([
                out.email_id,
                target,
                _safe_text(item.get("name", "")),
                _safe_text(item.get("extension", "")),
                _extension_risk_kr(item.get("extension_risk", "")),
                _safe_text(item.get("double_extension_pattern", "")),
                _status_kr(item.get("status", "")),
                item.get("malicious", ""),
                item.get("suspicious", ""),
                item.get("undetected", ""),
                item.get("harmless", ""),
                _bool_kr(item.get("is_suspicious", "")),
                _safe_text(item.get("error", "")),
            ])

    for row in ws_detail.iter_rows(min_row=2, max_row=ws_detail.max_row):
        verdict_cell = row[0]
        verdict_cell.fill = _verdict_fill(verdict_cell.value)

    # IOC근거 시트: 악성/의심 카운트가 1 이상이면 강조색 적용
    malicious_fill = PatternFill(fill_type="solid", start_color="FFC7CE", end_color="FFC7CE")
    suspicious_fill = PatternFill(fill_type="solid", start_color="FFF3CD", end_color="FFF3CD")
    for row in ws_ioc.iter_rows(min_row=2, max_row=ws_ioc.max_row):
        malicious_cell = row[0]
        suspicious_cell = row[1]
        if _to_int(malicious_cell.value) > 0:
            malicious_cell.fill = malicious_fill
        if _to_int(suspicious_cell.value) > 0:
            suspicious_cell.fill = suspicious_fill

    for ws in (ws_summary, ws_detail, ws_ioc, ws_url, ws_ip, ws_attachment):
        for row in ws.iter_rows(min_row=1, max_row=ws.max_row, min_col=1, max_col=ws.max_column):
            for cell in row:
                cell.alignment = Alignment(vertical="top", wrap_text=True)
        _auto_fit(ws)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_path = os.path.join(output_dir, f"이메일_분석_보고서_{timestamp}.xlsx")
    wb.save(output_path)
    return output_path
