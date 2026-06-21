from pydantic import BaseModel, Field
from typing import List, Dict, Optional, Any
from datetime import datetime
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AuditRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=65536, description="源代码")
    language: str = Field(default="python", description="编程语言: python/cpp/java/go")
    session_id: Optional[str] = None
    user_id: Optional[str] = None


class Vulnerability(BaseModel):
    id: str
    category: str
    severity: Severity
    title: str
    description: str
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    code_snippet: Optional[str] = None
    cwe: Optional[str] = None
    owasp: Optional[str] = None
    remediation: Optional[str] = None
    confidence: float = Field(..., ge=0.0, le=1.0)


class LLMAnalysis(BaseModel):
    model_name: str
    summary: str
    vulnerabilities: List[Vulnerability] = []
    code_quality: Dict[str, Any] = {}
    execution_notes: Optional[str] = None
    raw_response: Optional[str] = None
    analysis_time_ms: int = 0


class SandboxLogEntry(BaseModel):
    timestamp: str
    type: str
    content: str


class SandboxExecution(BaseModel):
    container_id: str
    image: str
    command: str
    language: str = "python"
    exit_code: Optional[int] = None
    stdout: List[SandboxLogEntry] = []
    stderr: List[SandboxLogEntry] = []
    syscalls: List[SandboxLogEntry] = []
    file_access: List[SandboxLogEntry] = []
    network_activity: List[SandboxLogEntry] = []
    duration_ms: int = 0
    timeout: bool = False
    killed: bool = False
    compile_error: Optional[str] = None


class CrossValidation(BaseModel):
    confirmed: List[str] = []
    model_a_only: List[str] = []
    model_b_only: List[str] = []
    disagreements: List[Dict[str, Any]] = []


class AuditReport(BaseModel):
    report_id: str
    timestamp: str
    language: str = "python"
    code_hash: str
    code_preview: str
    
    sandbox: SandboxExecution
    llm_analysis_a: LLMAnalysis
    llm_analysis_b: LLMAnalysis
    cross_validation: CrossValidation
    
    risk_score: float = Field(..., ge=0.0, le=10.0)
    overall_summary: str
    consolidated_vulns: List[Vulnerability] = []
    
    charts_data: Dict[str, Any] = {}
    
    html_report_path: Optional[str] = None
    pdf_report_path: Optional[str] = None


class AuditStatus(BaseModel):
    status: str
    progress: int = 0
    message: str
    report_id: Optional[str] = None
    extra: Optional[Dict[str, Any]] = None


class RepairRequest(BaseModel):
    report_id: str
    vuln_id: Optional[str] = None
    session_id: Optional[str] = None


class RepairResult(BaseModel):
    repair_id: str
    original_code: str
    fixed_code: str
    diff_patch: str
    llm_explanation: str
    validation: SandboxExecution
    new_audit_summary: Optional[str] = None
    new_vulns_found: List[Vulnerability] = []
    success: bool
    message: str


class SupportedLanguage(BaseModel):
    key: str
    name: str
    description: str
    file_ext: str
