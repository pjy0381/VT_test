from dataclasses import dataclass, field


@dataclass
class EmailRecord:
    filename: str
    email_id: str = ""
    subject: str = ""
    links: list = field(default_factory=list)
    attachments: list = field(default_factory=list)
    urls: list = field(default_factory=list)
    ip_links: list = field(default_factory=list)
    file_hashes: list = field(default_factory=list)
    has_urls: bool = False
    has_file_hashes: bool = False
    has_ip_url: bool = False
    categories: list = field(default_factory=list)
    is_text_only: bool = False
    url_analysis_results: dict = field(default_factory=dict)
    ip_analysis_results: dict = field(default_factory=dict)
    attachment_analysis_results: dict = field(default_factory=dict)


@dataclass
class EmailAnalysisOutput:
    filename: str
    email_id: str
    subject: str
    verdict: str
    confidence: str
    key_evidence: str
    reasons: list = field(default_factory=list)
    evidence: dict = field(default_factory=dict)
