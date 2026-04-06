#!/usr/bin/env python3
"""
메인 파일: EML 분석 시스템
- 실행 및 출력만 담당
"""

import eml_intake
from config import INPUT_DIR, OUTPUT_DIR, RESULT_DIR, VIRUSTOTAL_API_KEY
from email_analysis import load_email_records, summarize_records, build_email_output
from url_analysis import analyze_urls
from ip_analysis import analyze_ip_urls
from attchment_analysis import analyze_attachments
from report_excel import export_outputs_to_excel
from report import (
    print_startup,
    print_conversion_start,
    print_conversion_done,
    print_classification_stage,
    print_analysis_stage,
    print_email_analysis_start,
    print_email_verdict,
    print_output_list_summary,
    print_footer,
    print_summary,
)


def main():
    print_startup(INPUT_DIR, OUTPUT_DIR, bool(VIRUSTOTAL_API_KEY))

    print_conversion_start()
    try:
        eml_intake.main()
        print_conversion_done(True)
    except Exception as e:
        print_conversion_done(False, str(e))
        return

    print_classification_stage()
    records = load_email_records()
    summary = summarize_records(records)
    print_summary(summary, records)

    print_analysis_stage(len(records))
    outputs = []
    for index, record in enumerate(records, start=1):
        print_email_analysis_start(index, len(records), record)
        analyze_urls(record)
        analyze_ip_urls(record)
        
        analyze_attachments(record)
        output = build_email_output(record)
        outputs.append(output)
        print_email_verdict(output)

    print_output_list_summary(outputs)

    excel_path = export_outputs_to_excel(outputs, RESULT_DIR)
    print(f"\n📄 엑셀 결과 파일 생성: {excel_path}")

    print_footer()


if __name__ == "__main__":
    main()