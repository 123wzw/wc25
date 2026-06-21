import json
import time
import uuid
import httpx
import re
import difflib
from typing import List, Dict, Any, Tuple, Optional
from datetime import datetime

from .config import settings, SUPPORTED_LANGUAGES
from .schemas import Vulnerability, LLMAnalysis, Severity, SandboxExecution


CWE_MAP = {
    "命令注入": "CWE-78",
    "SQL注入": "CWE-89",
    "XSS": "CWE-79",
    "路径遍历": "CWE-22",
    "目录穿越": "CWE-22",
    "文件包含": "CWE-98",
    "RCE": "CWE-94",
    "代码执行": "CWE-94",
    "反序列化": "CWE-502",
    "硬编码密钥": "CWE-798",
    "弱加密": "CWE-327",
    "信息泄露": "CWE-200",
    "权限绕过": "CWE-284",
    "竞争条件": "CWE-362",
    "未授权访问": "CWE-862",
    "SSRF": "CWE-918",
    "XXE": "CWE-611",
    "CSRF": "CWE-352",
    "缓冲区溢出": "CWE-120",
    "格式化字符串": "CWE-134",
    "Use-After-Free": "CWE-416",
    "空指针": "CWE-476",
    "整数溢出": "CWE-190",
    "不安全随机数": "CWE-338",
}

OWASP_MAP = {
    "命令注入": "A03:2021-Injection",
    "SQL注入": "A03:2021-Injection",
    "XSS": "A03:2021-Injection",
    "RCE": "A03:2021-Injection",
    "反序列化": "A08:2021-Software and Data Integrity Failures",
    "硬编码密钥": "A02:2021-Cryptographic Failures",
    "弱加密": "A02:2021-Cryptographic Failures",
    "路径遍历": "A01:2021-Broken Access Control",
    "SSRF": "A10:2021-Server-Side Request Forgery",
    "缓冲区溢出": "A03:2021-Injection",
}


LANGUAGE_PROMPT_META = {
    "python": {
        "name": "Python",
        "code_block": "python",
        "expert_role": "Python代码安全审计专家",
        "common_vulns": "命令注入、代码执行、SQL注入、XSS、路径遍历、反序列化漏洞(pickle/marshal/shelve)、硬编码密钥、弱加密、信息泄露、权限问题、竞争条件、SSRF、XXE",
    },
    "cpp": {
        "name": "C++",
        "code_block": "cpp",
        "expert_role": "C/C++代码安全审计专家",
        "common_vulns": "缓冲区溢出(stack/heap overflow)、格式化字符串漏洞、Use-After-Free、Double-Free、空指针解引用、整数溢出/下溢、未初始化内存、命令注入(system/popen/execve)、路径遍历、硬编码密钥、竞态条件、权限问题",
    },
    "java": {
        "name": "Java",
        "code_block": "java",
        "expert_role": "Java代码安全审计专家",
        "common_vulns": "命令注入(Runtime.exec/ProcessBuilder)、SQL注入(JDBC拼接/MyBatis ${})、反序列化(ObjectInputStream/ readObject/XStream/Jackson)、路径遍历、XXE(XML解析)、SSRF(URL/HttpClient)、不安全随机数、硬编码密钥、JWT配置缺陷、表达式注入(Spring EL/OGNL)",
    },
    "go": {
        "name": "Go",
        "code_block": "go",
        "expert_role": "Go代码安全审计专家",
        "common_vulns": "命令注入(os/exec)、SQL注入、路径遍历、反序列化(gob/json.Unmarshal到interface{})、SSRF(net/http)、竞争条件、不安全随机数(math/rand而非crypto/rand)、整数溢出、硬编码密钥、nil指针panic、TLS配置不当",
    },
}


def _get_lang_meta(lang: str) -> Dict[str, str]:
    lang = lang.lower()
    if lang in LANGUAGE_PROMPT_META:
        return LANGUAGE_PROMPT_META[lang]
    return LANGUAGE_PROMPT_META["python"]


def build_audit_prompt(language: str, code: str, sandbox_logs: str) -> str:
    meta = _get_lang_meta(language)
    return f'''你是一位世界顶级的{meta["expert_role"]}。请对以下{meta["name"]}代码进行深度安全审计，严格按照JSON格式输出结果。

代码：
```{meta["code_block"]}
{code}
```

沙箱动态行为日志：
```
{sandbox_logs}
```

审计要求：
1. 识别所有安全漏洞，包括但不限于：{meta["common_vulns"]}
2. 结合动态行为日志分析实际风险
3. 为每个漏洞给出CWE和OWASP Top 10分类
4. 评估置信度(0.0-1.0)和严重级别(critical/high/medium/low/info)
5. 给出具体的修复建议（含代码示例）

请严格输出以下JSON格式（不要任何其他文字，不要markdown代码块）：
{{
  "summary": "整体安全评估摘要（中文，200字内）",
  "vulnerabilities": [
    {{
      "category": "漏洞分类，如：命令注入",
      "severity": "critical|high|medium|low|info",
      "title": "漏洞标题",
      "description": "漏洞详细描述",
      "line_start": 起始行号或null,
      "line_end": 结束行号或null,
      "code_snippet": "相关代码片段",
      "cwe": "CWE编号，如CWE-78",
      "owasp": "OWASP Top 10编号",
      "remediation": "修复建议（含具体代码）",
      "confidence": 0.0到1.0之间的置信度
    }}
  ],
  "code_quality": {{
    "has_dangerous_imports": true/false,
    "has_eval_exec": true/false,
    "has_network_access": true/false,
    "has_file_access": true/false,
    "has_command_exec": true/false,
    "overall_score": 0-100安全评分
  }},
  "execution_notes": "结合动态行为的特别说明"
}}'''


def build_repair_prompt(
    language: str,
    code: str,
    vuln_title: str,
    vuln_category: str,
    vuln_severity: str,
    vuln_description: str,
    vuln_remediation: Optional[str],
    code_snippet: Optional[str],
) -> str:
    meta = _get_lang_meta(language)
    remediation_text = vuln_remediation or "请参考最佳实践进行修复"
    snippet_text = code_snippet or "（未提供具体片段，参考完整代码）"

    return f'''你是一位世界顶级的{meta["expert_role"]}兼漏洞修复工程师。请修复以下{meta["name"]}代码中的安全漏洞。

## 漏洞详情
- **标题**: {vuln_title}
- **分类**: {vuln_category}
- **严重程度**: {vuln_severity}
- **描述**: {vuln_description}
- **修复建议参考**: {remediation_text}
- **相关代码片段**: 
```{meta["code_block"]}
{snippet_text}
```

## 完整源代码
```{meta["code_block"]}
{code}
```

## 修复要求
1. 只修复被指出的漏洞，不随意修改其他正常逻辑
2. 保持代码原有功能不变，不要重构或优化不相关部分
3. 修复方案必须能正常编译运行
4. 优先选择安全行业最佳实践方案

## 输出格式
请严格输出以下JSON格式（不要任何其他文字）：
{{
  "fixed_code": "修复后的完整源代码",
  "explanation": "修复说明（中文，说明改了什么、为什么这么改、如何消除了漏洞）",
  "changed_lines": [起始行号, 结束行号]
}}'''


def generate_unified_diff(original: str, fixed: str, fromfile: str = "original", tofile: str = "fixed") -> str:
    original_lines = original.splitlines(keepends=True)
    fixed_lines = fixed.splitlines(keepends=True)
    diff = difflib.unified_diff(
        original_lines,
        fixed_lines,
        fromfile=fromfile,
        tofile=tofile,
        n=3,
    )
    return "".join(diff)


class LLMAuditor:
    def __init__(self):
        self.base_url = settings.OLLAMA_BASE_URL.rstrip("/")
        self.model_a = settings.LLM_MODEL_A
        self.model_b = settings.LLM_MODEL_B
        self.timeout = settings.LLM_TIMEOUT

    def _build_prompt(self, code: str, sandbox: SandboxExecution, language: str = "python") -> str:
        all_logs = []
        for entry in sandbox.stdout:
            all_logs.append(f"[STDOUT] {entry.content}")
        for entry in sandbox.stderr:
            all_logs.append(f"[STDERR] {entry.content}")
        for entry in sandbox.syscalls:
            all_logs.append(f"[SYSCALL:{entry.type}] {entry.content}")
        for entry in sandbox.file_access:
            all_logs.append(f"[FILE:{entry.type}] {entry.content}")
        for entry in sandbox.network_activity:
            all_logs.append(f"[NET:{entry.type}] {entry.content}")
        if sandbox.compile_error:
            all_logs.append(f"[COMPILE ERROR] {sandbox.compile_error}")

        if not all_logs:
            all_logs.append("（无动态行为日志，代码可能未产生输出）")

        logs_str = "\n".join(all_logs[:200])
        return build_audit_prompt(language, code, logs_str)

    def _call_ollama(self, model: str, prompt: str, extra_options: Optional[Dict] = None) -> Tuple[Optional[str], int]:
        start = time.time()
        url = f"{self.base_url}/api/generate"
        options = {
            "temperature": 0.2,
            "top_p": 0.9,
            "num_ctx": 8192,
        }
        if extra_options:
            options.update(extra_options)
        payload = {
            "model": model,
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": options,
        }

        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.post(url, json=payload)
                resp.raise_for_status()
                data = resp.json()
                elapsed = int((time.time() - start) * 1000)
                return data.get("response", ""), elapsed
        except Exception as e:
            elapsed = int((time.time() - start) * 1000)
            print(f"[LLM] Error calling {model}: {e}")
            return None, elapsed

    def _parse_json_safe(self, text: str) -> Dict[str, Any]:
        if not text:
            return {"summary": "", "vulnerabilities": [], "code_quality": {}, "execution_notes": ""}

        try:
            match = re.search(r'\{[\s\S]*\}', text)
            if match:
                text = match.group(0)
            return json.loads(text)
        except (json.JSONDecodeError, Exception):
            try:
                lines = text.split("\n")
                summary = ""
                notes = ""

                for line in lines:
                    if "summary" in line.lower() and len(line) < 300:
                        summary = line.split(":", 1)[-1].strip().strip('"')
                    if "note" in line.lower() or "execution" in line.lower():
                        notes = line.split(":", 1)[-1].strip()

                return {
                    "summary": summary or "解析失败，见原始响应",
                    "vulnerabilities": [],
                    "code_quality": {},
                    "execution_notes": notes
                }
            except Exception:
                return {
                    "summary": "响应解析失败",
                    "vulnerabilities": [],
                    "code_quality": {},
                    "execution_notes": ""
                }

    def _parse_repair_json_safe(self, text: str, fallback_code: str) -> Dict[str, Any]:
        if not text:
            return {"fixed_code": fallback_code, "explanation": "模型无响应", "changed_lines": []}
        try:
            match = re.search(r'\{[\s\S]*\}', text)
            if match:
                text = match.group(0)
            parsed = json.loads(text)
            if not parsed.get("fixed_code"):
                parsed["fixed_code"] = fallback_code
            return parsed
        except Exception:
            # Fallback: try to find a code block
            try:
                match = re.search(r'```\w*\n([\s\S]*?)```', text)
                if match:
                    return {
                        "fixed_code": match.group(1).rstrip("\n") + "\n",
                        "explanation": "从代码块提取（JSON解析失败）",
                        "changed_lines": [],
                    }
            except Exception:
                pass
            return {"fixed_code": fallback_code, "explanation": "解析失败", "changed_lines": []}

    def _enrich_vuln(self, vuln: Dict) -> Dict:
        category = vuln.get("category", "")
        if not vuln.get("cwe"):
            for key, cwe in CWE_MAP.items():
                if key in category:
                    vuln["cwe"] = cwe
                    break
        if not vuln.get("owasp"):
            for key, owasp in OWASP_MAP.items():
                if key in category:
                    vuln["owasp"] = owasp
                    break
        vuln.setdefault("confidence", 0.7)
        return vuln

    def _build_vuln_obj(self, data: Dict, model_prefix: str) -> List[Vulnerability]:
        vulns = []
        raw_vulns = data.get("vulnerabilities", []) or []
        for idx, v in enumerate(raw_vulns):
            v = self._enrich_vuln(v)
            try:
                vulns.append(Vulnerability(
                    id=f"{model_prefix}-{idx:03d}-{uuid.uuid4().hex[:6]}",
                    category=v.get("category", "未分类"),
                    severity=Severity(v.get("severity", "medium").lower()),
                    title=v.get("title", "未命名漏洞"),
                    description=v.get("description", ""),
                    line_start=v.get("line_start"),
                    line_end=v.get("line_end"),
                    code_snippet=v.get("code_snippet"),
                    cwe=v.get("cwe"),
                    owasp=v.get("owasp"),
                    remediation=v.get("remediation"),
                    confidence=float(v.get("confidence", 0.5)),
                ))
            except Exception as e:
                print(f"[LLM] Vuln parse error: {e}")
                continue
        return vulns

    def audit_single(self, model: str, code: str, sandbox: SandboxExecution, prefix: str, language: str = "python") -> LLMAnalysis:
        start = time.time()
        prompt = self._build_prompt(code, sandbox, language)
        raw_text, call_ms = self._call_ollama(model, prompt)
        parse_ms = 0

        if raw_text is None:
            return LLMAnalysis(
                model_name=model,
                summary=f"模型 {model} 调用失败，请检查Ollama服务是否运行。",
                vulnerabilities=[],
                code_quality={},
                execution_notes="LLM服务不可用",
                raw_response=None,
                analysis_time_ms=call_ms
            )

        parse_start = time.time()
        parsed = self._parse_json_safe(raw_text)
        parse_ms = int((time.time() - parse_start) * 1000)
        vulns = self._build_vuln_obj(parsed, prefix)

        return LLMAnalysis(
            model_name=model,
            summary=parsed.get("summary", ""),
            vulnerabilities=vulns,
            code_quality=parsed.get("code_quality", {}) or {},
            execution_notes=parsed.get("execution_notes"),
            raw_response=raw_text[:5000] if raw_text else None,
            analysis_time_ms=call_ms + parse_ms
        )

    def dual_audit(self, code: str, sandbox: SandboxExecution, language: str = "python") -> Tuple[LLMAnalysis, LLMAnalysis]:
        result_a = self.audit_single(self.model_a, code, sandbox, "A", language)
        result_b = self.audit_single(self.model_b, code, sandbox, "B", language)
        return result_a, result_b

    # ------------------------------------------------------------------
    # 漏洞一键修复
    # ------------------------------------------------------------------
    def generate_fix(
        self,
        language: str,
        code: str,
        vuln: Vulnerability,
    ) -> Tuple[str, str, str]:
        """
        调用LLM生成修复后的代码。
        返回: (fixed_code, explanation, diff_patch)
        """
        lang = language.lower()
        if lang not in LANGUAGE_PROMPT_META:
            lang = "python"

        prompt = build_repair_prompt(
            language=lang,
            code=code,
            vuln_title=vuln.title,
            vuln_category=vuln.category,
            vuln_severity=vuln.severity.value,
            vuln_description=vuln.description,
            vuln_remediation=vuln.remediation,
            code_snippet=vuln.code_snippet,
        )

        # 修复时让模型A和B各生成一版，选择与原代码diff较小且不同的版本
        best_fixed = None
        best_explanation = "修复失败"
        best_diff_size = float("inf")

        for model in [self.model_a, self.model_b]:
            raw_text, _ = self._call_ollama(model, prompt, extra_options={"temperature": 0.3, "num_ctx": 12288})
            if not raw_text:
                continue
            parsed = self._parse_repair_json_safe(raw_text, code)
            fixed = parsed.get("fixed_code") or code
            explanation = parsed.get("explanation", "") or "模型未说明"
            if not fixed.strip():
                continue
            diff = generate_unified_diff(code, fixed)
            diff_size = len(diff)
            if 0 < diff_size < best_diff_size and fixed.strip() != code.strip():
                best_diff_size = diff_size
                best_fixed = fixed
                best_explanation = explanation

        if best_fixed is None:
            # fallback: return original with a note
            best_fixed = code
            best_explanation = "两个模型均未生成有效修复。请尝试手动修复或调整漏洞描述。"

        diff_patch = generate_unified_diff(code, best_fixed)
        return best_fixed, best_explanation, diff_patch


def cross_validate(a: LLMAnalysis, b: LLMAnalysis) -> Tuple:
    a_ids = set(v.id for v in a.vulnerabilities)
    b_ids = set(v.id for v in b.vulnerabilities)

    def key(v):
        return (v.category, (v.title or "")[:50], (v.code_snippet or "")[:80])

    a_keys = {key(v): v for v in a.vulnerabilities}
    b_keys = {key(v): v for v in b.vulnerabilities}

    confirmed = []
    model_a_only = []
    model_b_only = []
    disagreements = []

    for k, va in a_keys.items():
        if k in b_keys:
            vb = b_keys[k]
            confirmed.append(va.id)
            confirmed.append(vb.id)
            if va.severity != vb.severity:
                disagreements.append({
                    "title": va.title,
                    "category": va.category,
                    "severity_a": va.severity.value,
                    "severity_b": vb.severity.value,
                    "confidence_a": va.confidence,
                    "confidence_b": vb.confidence,
                    "note": "两模型对严重程度判断不同"
                })
        else:
            model_a_only.append(va.id)

    for k, vb in b_keys.items():
        if k not in a_keys:
            model_b_only.append(vb.id)

    from .schemas import CrossValidation
    cv = CrossValidation(
        confirmed=confirmed,
        model_a_only=model_a_only,
        model_b_only=model_b_only,
        disagreements=disagreements
    )

    consolidated = []
    for k, va in a_keys.items():
        if k in b_keys:
            vb = b_keys[k]
            best = va if va.confidence >= vb.confidence else vb
            consolidated.append(best)
        else:
            if va.confidence >= 0.6:
                consolidated.append(va)

    for k, vb in b_keys.items():
        if k not in a_keys and vb.confidence >= 0.6:
            consolidated.append(vb)

    return cv, consolidated
