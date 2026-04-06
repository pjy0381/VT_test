import requests
import time
from config import VIRUSTOTAL_API_KEY, VT_RATE_LIMIT_DELAY_SECONDS
from report import (
    print_ip_item_start,
    print_ip_item_result,
    print_ip_item_error,
)


def analyze_ip_urls(record):
    """EmailRecord의 IP URLs를 VirusTotal API로 분석"""
    if not record.has_ip_url or not record.ip_links:
        return

    headers = {
        "accept": "application/json",
        "x-apikey": VIRUSTOTAL_API_KEY
    }

    results = {}
    for url in record.ip_links:
        print_ip_item_start(url)
        try:
            from urllib.parse import urlparse
            domain = urlparse(url).netloc.split("@")[-1].split(":")[0]
            if not domain:
                continue

            # VirusTotal IP 조회
            ip_url = f"https://www.virustotal.com/api/v3/ip_addresses/{domain}"
            response = requests.get(ip_url, headers=headers)

            if response.status_code == 200:
                data = response.json()
                attributes = data['data']['attributes']

                last_analysis_stats = attributes.get('last_analysis_stats', {})
                malicious = last_analysis_stats.get('malicious', 0)
                undetected = last_analysis_stats.get('undetected', 0)
                harmless = last_analysis_stats.get('harmless', 0)
                suspicious = last_analysis_stats.get('suspicious', 0)

                results[url] = {
                    'status': 'completed',
                    'malicious': malicious,
                    'undetected': undetected,
                    'harmless': harmless,
                    'suspicious': suspicious,
                    'is_suspicious': malicious > 0 or suspicious > 0
                }
                print_ip_item_result(malicious, suspicious)
            else:
                message = f'API 요청 실패: {response.status_code}'
                results[url] = {'status': 'error', 'error': message}
                print_ip_item_error(message)

            time.sleep(VT_RATE_LIMIT_DELAY_SECONDS)

        except Exception as e:
            message = str(e)
            results[url] = {'status': 'error', 'error': message}
            print_ip_item_error(message)

    record.ip_analysis_results = results
    return results
