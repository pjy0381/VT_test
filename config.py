# 설정 파일
# API 키, 경로 등 설정 값들을 여기서 관리
from pathlib import Path

# VirusTotal API 키
VIRUSTOTAL_API_KEY = "키 입력"

# 입력/출력 경로
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

INPUT_DIR = str(DATA_DIR / "eml")
OUTPUT_DIR = str(DATA_DIR / "json")
RESULT_DIR = str(DATA_DIR / "result")

# VirusTotal API 요청 간 지연 시간(초)
VT_ANALYSIS_WAIT_SECONDS = 15
VT_RATE_LIMIT_DELAY_SECONDS = 1

# 첨부파일 확장자 기반 정책
ATTACHMENT_EXTENSION_POLICY = {
    "high": {
        "exe", "dll", "js", "jse", "vbs", "vbe", "ps1", "psm1", "scr",
        "bat", "cmd", "jar", "hta", "msi", "docm", "xlsm"
    },
    "medium": {
        "zip", "rar", "7z", "iso", "img", "lnk", "unknown"
    },
    "low": {
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv",
        "png", "jpg", "jpeg", "gif"
    },
}

# URL 요약/중요 경로 정책
NORMALIZE_WWW_DOMAIN = True
CRITICAL_URL_KEYWORDS = {
    "login", "signin", "sign-in", "auth", "verify",
    "payment", "pay", "billing", "invoice", "checkout",
    "download", "update", "secure", "account", "password",
}

# URL 리스크/조회 최적화 정책
# 도메인 화이트리스트(정확 일치)
URL_WHITELIST_DOMAINS = set()

# 도메인 화이트리스트(서브도메인 포함)
URL_WHITELIST_SUFFIXES = set()

# 일반적으로 정적 리소스로 간주되는 저위험 확장자
LOW_RISK_URL_EXTENSIONS = {
    "pdf", "png", "jpg", "jpeg", "gif", "webp", "svg", "ico",
    "css", "woff", "woff2", "ttf", "eot", "txt",
}

# URL 경로 확장자 중 고위험으로 간주할 항목
HIGH_RISK_URL_EXTENSIONS = {
    "js", "jse", "exe", "dll", "scr", "bat", "cmd", "ps1", "vbs", "jar", "msi",
}

# 개인정보 최소수집 정책
# True면 URL의 query/fragment를 저장/분석에서 제거합니다.
PRIVACY_STRICT_URL_COLLECTION = True

# strict=False일 때 민감 키 값만 마스킹할 때 사용하는 키 목록
SENSITIVE_QUERY_KEYS = {
    "email", "mail", "name", "phone", "mobile", "userid", "user_id", "id",
    "token", "auth", "session", "password", "passwd", "ssn", "jumin",
    "resident_id", "birth", "birthday", "account", "card", "rrn",
}