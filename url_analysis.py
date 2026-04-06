import requests
import time
from config import (
    VIRUSTOTAL_API_KEY,
    VT_ANALYSIS_WAIT_SECONDS,
    VT_RATE_LIMIT_DELAY_SECONDS,
)
from report import (
    print_url_item_start,
    print_url_submit_success,
    print_url_item_result,
    print_url_item_error,
)


# Run-scoped cache to prevent duplicate VT lookups for the same URL.
URL_ANALYSIS_CACHE = {}


def analyze_urls(record):
    """EmailRecord의 URLs를 VirusTotal API로 분석"""
    if not record.urls:
        return

    headers = {
        "accept": "application/json",
        "x-apikey": VIRUSTOTAL_API_KEY
    }

    results = {}
    for url in record.urls:
        print_url_item_start(url)
        cached = URL_ANALYSIS_CACHE.get(url)
        if cached is not None:
            results[url] = dict(cached)
            if cached.get('status') == 'completed':
                print_url_item_result(cached.get('malicious', 0), cached.get('suspicious', 0))
            elif cached.get('error'):
                print_url_item_error(f"캐시 재사용: {cached.get('error')}")
            else:
                print_url_item_error(f"캐시 재사용: {cached.get('status', 'unknown')}")
            continue

        try:
            # URL 제출
            submit_url = "https://www.virustotal.com/api/v3/urls"
            submit_data = {"url": url}
            submit_response = requests.post(submit_url, headers=headers, data=submit_data)

            if submit_response.status_code == 200:
                analysis_id = submit_response.json()['data']['id']
                print_url_submit_success(analysis_id)

                # 분석 결과 조회
                analysis_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
                time.sleep(VT_ANALYSIS_WAIT_SECONDS)

                analysis_response = requests.get(analysis_url, headers=headers)

                if analysis_response.status_code == 200:
                    data = analysis_response.json()
                    status = data['data']['attributes']['status']

                    if status == 'completed':
                        stats = data['data']['attributes']['stats']
                        malicious = stats.get('malicious', 0)
                        undetected = stats.get('undetected', 0)
                        harmless = stats.get('harmless', 0)
                        suspicious = stats.get('suspicious', 0)

                        results[url] = {
                            'status': 'completed',
                            'malicious': malicious,
                            'undetected': undetected,
                            'harmless': harmless,
                            'suspicious': suspicious,
                            'is_suspicious': malicious > 0 or suspicious > 0
                        }
                        URL_ANALYSIS_CACHE[url] = dict(results[url])
                        print_url_item_result(malicious, suspicious)
                    else:
                        message = f'분석 미완료: {status}'
                        results[url] = {'status': 'pending', 'error': message}
                        URL_ANALYSIS_CACHE[url] = dict(results[url])
                        print_url_item_error(message)
                else:
                    message = f'분석 조회 실패: {analysis_response.status_code}'
                    results[url] = {'status': 'error', 'error': message}
                    URL_ANALYSIS_CACHE[url] = dict(results[url])
                    print_url_item_error(message)
            else:
                message = f'제출 실패: {submit_response.status_code}'
                results[url] = {'status': 'error', 'error': message}
                URL_ANALYSIS_CACHE[url] = dict(results[url])
                print_url_item_error(message)

            time.sleep(VT_RATE_LIMIT_DELAY_SECONDS)

        except Exception as e:
            message = str(e)
            results[url] = {'status': 'error', 'error': message}
            URL_ANALYSIS_CACHE[url] = dict(results[url])
            print_url_item_error(message)

    record.url_analysis_results = results
    return results