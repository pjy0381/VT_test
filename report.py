from email_analysis import summarize_analysis_results


def print_startup(input_dir, output_dir, has_api_key):
    print("🔍 EML 분석 시스템 시작")
    print(f"📁 입력 폴더: {input_dir}")
    print(f"📁 출력 폴더: {output_dir}")
    print(f"🔑 API 키 설정: {'✓' if has_api_key else '✗'}")


def print_conversion_start():
    print("\n📧 1단계: EML → JSON 변환")
    print("   🔄 변환 작업 시작...")


def print_conversion_done(success, error_message=""):
    if success:
        print("   ✅ 변환 작업 완료")
    else:
        print(f"   ❌ 변환 작업 실패: {error_message}")


def print_classification_stage():
    print("\n📊 2단계: 메일 분류")


def print_analysis_stage(total_count):
    print("\n🧪 3단계: 이메일 단위 통합 분석")
    print(f"   📬 분석 대상 메일: {total_count}개")


def print_email_analysis_start(index, total, record):
    print(f"\n   [{index}/{total}] {record.filename}")
    print(f"      카테고리: {', '.join(record.categories)}")


def print_email_verdict(output):
    print(f"      판정: {output.verdict} (신뢰도: {output.confidence})")
    print(f"      핵심근거: {output.key_evidence}")
    for reason in output.reasons:
        print(f"      근거: {reason}")


def print_url_stage_start(count):
    print("\n🔗 3단계: URL 분석")
    if count:
        print(f"   🔍 URL 포함 메일 {count}개 분석 시작...")
    else:
        print("   ℹ️  URL 포함 메일 없음")


def print_url_stage_done():
    print("   ✅ URL 분석 완료")


def print_url_item_start(url):
    print(f"\n   🔎 URL 분석 중: {url}")


def print_url_submit_success(analysis_id):
    print(f"   📮 URL 제출 성공 (analysis_id: {analysis_id})")


def print_url_item_result(malicious, suspicious):
    print(f"   결과: 악성 {malicious}, 의심 {suspicious}")


def print_url_item_error(message):
    print(f"   ⚠️  URL 분석 오류: {message}")


def print_ip_stage_start(count):
    print("\n🌐 4단계: IP URL 분석")
    if count:
        print(f"   🔍 IP URL 포함 메일 {count}개 분석 시작...")
    else:
        print("   ℹ️  IP URL 포함 메일 없음")


def print_ip_stage_done():
    print("   ✅ IP URL 분석 완료")


def print_ip_item_start(url):
    print(f"\n   🔎 IP URL 분석 중: {url}")


def print_ip_item_result(malicious, suspicious):
    print(f"   결과: 악성 {malicious}, 의심 {suspicious}")


def print_ip_item_error(message):
    print(f"   ⚠️  IP 분석 오류: {message}")


def print_attachment_stage_start(count):
    print("\n📎 5단계: 파일 해시 분석")
    if count:
        print(f"   🔍 파일 해시 포함 메일 {count}개 분석 시작...")
    else:
        print("   ℹ️  파일 해시 포함 메일 없음")


def print_attachment_stage_done():
    print("   ✅ 파일 해시 분석 완료")


def print_attachment_item_start(filename):
    print(f"\n   🔎 파일 해시 분석 중: {filename}")


def print_attachment_item_result(malicious, suspicious):
    print(f"   결과: 악성 {malicious}, 의심 {suspicious}")


def print_attachment_item_error(message):
    print(f"   ⚠️  파일 해시 분석 오류: {message}")


def print_output_list_summary(outputs):
    malicious = [o for o in outputs if o.verdict == "malicious"]
    phishing = [o for o in outputs if o.verdict == "phishing_suspected"]
    inconclusive = [o for o in outputs if o.verdict == "inconclusive"]
    safe = [o for o in outputs if o.verdict == "safe"]

    print("\n" + "="*70)
    print("   📌 최종 판정 결과")
    print("="*70)
    print(f"   악성: {len(malicious)}개")
    print(f"   피싱 의심: {len(phishing)}개")
    print(f"   판정 보류: {len(inconclusive)}개")
    print(f"   안전: {len(safe)}개")

    if malicious:
        print("\n   🚨 악성 메일 목록")
        for item in malicious:
            print(f"      - {item.filename}")

    if phishing:
        print("\n   ⚠️  피싱 의심 메일 목록")
        for item in phishing:
            print(f"      - {item.filename}")

    if inconclusive:
        print("\n   🕒 판정 보류 메일 목록")
        for item in inconclusive:
            print(f"      - {item.filename}")

    if safe:
        print("\n   ✅ 안전 메일 목록")
        for item in safe:
            print(f"      - {item.filename}")


def print_summary(summary, records):
    ip_records = summary.get('ip', [])
    attachment_records = summary.get('attachment', [])
    url_records = summary.get('url', [])
    text_only_records = summary.get('text_only', [])

    risky_count = len([record for record in records if not record.is_text_only])
    print(f"   ⚠️  위험 요소 포함 메일: {risky_count}개")
    print("      (텍스트 전용 메일만 안전한 메일로 처리합니다.)")
    print("      동일 메일이 여러 카테고리에 걸릴 수 있습니다.")

    if ip_records:
        print(f"      🌐 IP URL 포함 메일: {len(ip_records)}개")
        for r in ip_records:
            categories = ", ".join(r.categories)
            print(f"         └─ {r.filename} [{categories}]")

    if attachment_records:
        print(f"      📎 파일 해시 포함 메일: {len(attachment_records)}개")
        for r in attachment_records:
            categories = ", ".join(r.categories)
            print(f"         └─ {r.filename} [{categories}]")

    if url_records:
        print(f"      🔗 URL 포함 메일: {len(url_records)}개")
        for r in url_records:
            categories = ", ".join(r.categories)
            print(f"         └─ {r.filename} [{categories}]")

    print(f"\n   ✅ 안전한 메일 (텍스트만): {len(text_only_records)}개")
    if text_only_records:
        for r in text_only_records:
            print(f"      └─ {r.filename}")

def print_url_analysis_summary(records):
    total, suspicious, errors = summarize_analysis_results(records, 'url_analysis_results')
    if total == 0:
        print("   ℹ️  URL 분석 결과가 없습니다.")
        return
    print(f"   ✅ URL 분석 결과: 총 {total}개 URL, 의심/악성 {suspicious}개, 오류 {errors}개")


def print_ip_analysis_summary(records):
    total, suspicious, errors = summarize_analysis_results(records, 'ip_analysis_results')
    if total == 0:
        print("   ℹ️  IP 분석 결과가 없습니다.")
        return
    print(f"   ✅ IP 분석 결과: 총 {total}개 IP URL, 의심/악성 {suspicious}개, 오류 {errors}개")


def print_attachment_analysis_summary(records):
    total, suspicious, errors = summarize_analysis_results(records, 'attachment_analysis_results')
    if total == 0:
        print("   ℹ️  파일 해시 분석 결과가 없습니다.")
        return
    print(f"   ✅ 파일 해시 분석 결과: 총 {total}개 해시, 의심/악성 {suspicious}개, 오류 {errors}개")


def print_footer():
    print("\n" + "=" * 70)
    print("   ✅ 분석 종료")
    print("=" * 70)
