import { useState, useRef, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import Editor from '@monaco-editor/react'
import {
  Play, Shield, Brain, Container, FileBarChart,
  AlertTriangle, CheckCircle2, Clock, Download,
  Loader2, Zap, RefreshCw, Terminal, Server, Code2, ChevronDown
} from 'lucide-react'
import { motion, AnimatePresence } from 'framer-motion'
import axios from 'axios'

const SAMPLE_CODES = {
  python: `# 示例：包含典型安全漏洞的代码
import os
import subprocess
import pickle
import sqlite3
from flask import request

def unsafe_user_input():
    # 危险1：命令注入
    user_domain = request.args.get("domain", "example.com")
    result = subprocess.run(f"ping -c 1 {user_domain}", shell=True, capture_output=True)
    
    # 危险2：路径遍历
    filename = request.args.get("file")
    with open(f"/var/data/{filename}", "r") as f:
        data = f.read()
    
    # 危险3：SQL注入
    username = request.form["username"]
    conn = sqlite3.connect("app.db")
    conn.execute(f"SELECT * FROM users WHERE name = '{username}'")
    
    # 危险4：不安全反序列化
    serialized = request.cookies.get("session")
    session = pickle.loads(serialized)
    
    # 危险5：eval代码执行
    expr = request.args.get("expr", "1+1")
    value = eval(expr)
    
    return {"status": "ok", "value": value}
`,
  cpp: `// 示例：C++ 典型安全漏洞代码
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <iostream>

void process_user(char* input) {
    // 危险1：缓冲区溢出
    char buffer[64];
    strcpy(buffer, input);  // 无长度检查

    char fmt[128];
    snprintf(fmt, sizeof(fmt), input);
    // 危险2：格式化字符串
    printf(fmt);

    // 危险3：命令注入
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "ping -c 1 %s", input);
    system(cmd);
}

int main(int argc, char** argv) {
    if (argc > 1) {
        process_user(argv[1]);
    }
    return 0;
}
`,
  java: `// 示例：Java 典型安全漏洞代码
import java.io.*;
import java.sql.*;
import java.net.*;
import javax.servlet.http.*;

public class VulnerableServlet extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String user = req.getParameter("username");
        String domain = req.getParameter("domain");
        String file = req.getParameter("file");

        // 危险1：SQL注入
        Connection conn = DriverManager.getConnection("jdbc:h2:mem:test");
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE name = '" + user + "'");

        // 危险2：命令注入
        Runtime rt = Runtime.getRuntime();
        Process p = rt.exec("ping -c 1 " + domain);

        // 危险3：路径遍历
        FileInputStream fis = new FileInputStream("/var/data/" + file);

        // 危险4：不安全反序列化
        ObjectInputStream ois = new ObjectInputStream(req.getInputStream());
        Object session = ois.readObject();
    }
}
`,
  go: `// 示例：Go 典型安全漏洞代码
package main

import (
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"
	"os"
)

func handler(w http.ResponseWriter, r *http.Request) {
	user := r.URL.Query().Get("username")
	domain := r.URL.Query().Get("domain")
	file := r.URL.Query().Get("file")

	// 危险1：SQL注入
	db, _ := sql.Open("sqlite3", "app.db")
	rows, _ := db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", user))
	defer rows.Close()

	// 危险2：命令注入
	cmd := exec.Command("bash", "-c", "ping -c 1 "+domain)
	out, _ := cmd.Output()
	w.Write(out)

	// 危险3：路径遍历
	data, _ := os.ReadFile("/var/data/" + file)
	w.Write(data)
}

func main() {
	http.HandleFunc("/", handler)
	http.ListenAndServe(":8080", nil)
}
`,
}

const STEPS = [
  { key: 'sandbox', label: 'Docker沙箱执行', icon: Container, color: '#58a6ff' },
  { key: 'sandbox_done', label: '沙箱执行完成', icon: CheckCircle2, color: '#3fb950' },
  { key: 'llm_a', label: '模型A审计中', icon: Brain, color: '#58a6ff' },
  { key: 'llm_a_done', label: '模型A完成', icon: CheckCircle2, color: '#3fb950' },
  { key: 'llm_b', label: '模型B审计中', icon: Brain, color: '#f778ba' },
  { key: 'llm_b_done', label: '模型B完成', icon: CheckCircle2, color: '#3fb950' },
  { key: 'cross', label: '交叉验证合并', icon: RefreshCw, color: '#bc8cff' },
  { key: 'report', label: '生成报告', icon: FileBarChart, color: '#d29922' },
  { key: 'done', label: '审计完成', icon: Shield, color: '#3fb950' },
]

const LANGUAGE_MONACO_MAP = {
  python: 'python',
  cpp: 'cpp',
  java: 'java',
  go: 'go',
}

const LANGUAGE_FILE_MAP = {
  python: 'user_code.py',
  cpp: 'user_code.cpp',
  java: 'Main.java',
  go: 'main.go',
}

export default function Home() {
  const navigate = useNavigate()
  const [language, setLanguage] = useState('python')
  const [languages, setLanguages] = useState([
    { key: 'python', name: 'Python', description: 'Python 3.11', file_ext: 'py' },
  ])
  const [code, setCode] = useState(SAMPLE_CODES.python)
  const [auditing, setAuditing] = useState(false)
  const [sessionId, setSessionId] = useState(null)
  const [status, setStatus] = useState(null)
  const [error, setError] = useState(null)
  const wsRef = useRef(null)
  const pollTimerRef = useRef(null)

  useEffect(() => {
    loadLanguages()
    return () => {
      if (wsRef.current) wsRef.current.close()
      if (pollTimerRef.current) clearInterval(pollTimerRef.current)
    }
  }, [])

  const loadLanguages = async () => {
    try {
      const res = await axios.get('/api/languages')
      if (res.data && Array.isArray(res.data) && res.data.length) {
        setLanguages(res.data)
      }
    } catch (e) {
      // 保留默认列表
    }
  }

  const currentStepIdx = STEPS.findIndex(s => s.key === status?.status)
  const currentProgress = status?.progress || 0

  const handleLanguageChange = (newLang) => {
    setLanguage(newLang)
    if (SAMPLE_CODES[newLang]) {
      setCode(SAMPLE_CODES[newLang])
    }
  }

  const handleSubmit = async () => {
    if (!code.trim()) {
      setError('请输入代码')
      return
    }
    if (code.length > 65536) {
      setError('代码长度超过 64KB 上限')
      return
    }
    setAuditing(true)
    setError(null)
    setStatus({ status: 'queued', progress: 0, message: '初始化任务...' })

    try {
      const res = await axios.post('/api/audit', { code, language })
      const sid = res.data.session_id || sessionIdGenerator()
      setSessionId(sid)
      startStatusPolling(sid)
      startWebSocket(sid)
    } catch (e) {
      setError(`提交失败: ${e.message}`)
      setAuditing(false)
    }
  }

  const sessionIdGenerator = () => Math.random().toString(36).slice(2, 14)

  const startStatusPolling = (sid) => {
    const poll = async () => {
      try {
        const r = await axios.get(`/api/audit/${sid}/status`)
        const s = r.data
        setStatus(s)
        if (s.status === 'done' && s.report_id) {
          clearInterval(pollTimerRef.current)
          setTimeout(() => {
            navigate(`/report/${s.report_id}`)
          }, 800)
        } else if (s.status === 'error') {
          clearInterval(pollTimerRef.current)
          setAuditing(false)
          setError(s.message)
        }
      } catch (e) {
        // ignore
      }
    }
    pollTimerRef.current = setInterval(poll, 800)
    poll()
  }

  const startWebSocket = (sid) => {
    try {
      const proto = location.protocol === 'https:' ? 'wss:' : 'ws:'
      const ws = new WebSocket(`${proto}//${location.host}/ws/audit/${sid}`)
      ws.onmessage = (ev) => {
        try {
          const data = JSON.parse(ev.data)
          if (data.status) setStatus(data)
        } catch {}
      }
      wsRef.current = ws
    } catch {}
  }

  const handleLoadSample = () => {
    if (SAMPLE_CODES[language]) {
      setCode(SAMPLE_CODES[language])
    }
  }

  const handleClear = () => {
    setCode('')
  }

  const langMeta = languages.find(l => l.key === language) || languages[0]
  const filename = LANGUAGE_FILE_MAP[language] || 'user_code'

  return (
    <div className="space-y-6">
      <motion.div
        initial={{ opacity: 0, y: -10 }}
        animate={{ opacity: 1, y: 0 }}
        className="rounded-2xl p-8 bg-gradient-to-br from-[#161b22] via-[#1c2333] to-[#231b2e] border border-audit-border glow-border relative overflow-hidden"
      >
        <div className="absolute inset-0 opacity-30 pointer-events-none"
          style={{
            backgroundImage: 'radial-gradient(circle at 20% 20%, rgba(88,166,255,0.25), transparent 40%), radial-gradient(circle at 80% 80%, rgba(247,120,186,0.2), transparent 40%)'
          }}
        />
        <div className="relative z-10 flex flex-col md:flex-row md:items-center md:justify-between gap-6">
          <div>
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-audit-accent/15 text-audit-accent text-xs font-medium ring-1 ring-audit-accent/30 mb-3">
              <Zap className="w-3 h-3" /> ENTERPRISE GRADE · v1.2
            </div>
            <h2 className="text-3xl md:text-4xl font-bold text-white leading-tight">
              双模型交叉审计 · Docker沙箱<br className="md:hidden"/>
              <span className="gradient-text glow-text">隔离执行安全分析</span>
            </h2>
            <p className="text-audit-muted mt-3 max-w-xl">
              选择编程语言 → 粘贴代码 → 隔离容器安全执行 → 两个本地大语言模型独立审计 → 交叉验证合并漏洞 → 生成可视化深度报告
            </p>
          </div>
          <div className="flex flex-wrap gap-3">
            <FeatureBadge icon={Container} color="#58a6ff" text="Docker隔离沙箱" />
            <FeatureBadge icon={Brain} color="#f778ba" text="双LLM交叉审计" />
            <FeatureBadge icon={Shield} color="#3fb950" text="CWE/OWASP分类" />
            <FeatureBadge icon={FileBarChart} color="#d29922" text="可视化报告" />
          </div>
        </div>
      </motion.div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="xl:col-span-2">
          <div className="bg-audit-panel rounded-2xl border border-audit-border overflow-hidden">
            <div className="h-12 px-4 flex items-center justify-between border-b border-audit-border bg-[#0d1117]">
              <div className="flex items-center gap-3">
                <div className="flex gap-1.5">
                  <div className="w-3 h-3 rounded-full bg-[#ff5f57]"></div>
                  <div className="w-3 h-3 rounded-full bg-[#febc2e]"></div>
                  <div className="w-3 h-3 rounded-full bg-[#28c840]"></div>
                </div>
                <span className="text-sm font-medium text-white">{filename}</span>
                <span className="text-xs text-audit-muted">{code.length} 字符 · {code.split('\n').length} 行</span>

                <div className="relative ml-3">
                  <select
                    value={language}
                    onChange={(e) => handleLanguageChange(e.target.value)}
                    className="appearance-none bg-[#161b22] border border-audit-border rounded-md pl-3 pr-8 py-1 text-sm text-white focus:outline-none focus:ring-1 focus:ring-audit-accent cursor-pointer"
                  >
                    {languages.map(l => (
                      <option key={l.key} value={l.key}>{l.name}</option>
                    ))}
                  </select>
                  <ChevronDown className="w-3.5 h-3.5 text-audit-muted absolute right-2 top-1/2 -translate-y-1/2 pointer-events-none" />
                </div>
                {langMeta && (
                  <span className="text-[10px] px-2 py-0.5 rounded bg-audit-border/40 text-audit-muted">{langMeta.description}</span>
                )}
              </div>
              <div className="flex gap-2">
                <button onClick={handleLoadSample} className="text-xs px-3 py-1.5 rounded-md text-audit-muted hover:text-audit-text hover:bg-audit-border/40 transition">
                  加载示例漏洞代码
                </button>
                <button onClick={handleClear} className="text-xs px-3 py-1.5 rounded-md text-audit-muted hover:text-audit-text hover:bg-audit-border/40 transition">
                  清空
                </button>
              </div>
            </div>
            <div className="h-[520px]">
              <Editor
                height="100%"
                language={LANGUAGE_MONACO_MAP[language] || 'plaintext'}
                theme="vs-dark"
                value={code}
                onChange={(v) => setCode(v || '')}
                loading={<div className="p-8 text-audit-muted text-sm">编辑器加载中...</div>}
                options={{
                  minimap: { enabled: false },
                  fontSize: 13.5,
                  fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
                  lineNumbers: 'on',
                  automaticLayout: true,
                  scrollBeyondLastLine: false,
                  wordWrap: 'on',
                  padding: { top: 16, bottom: 16 },
                  renderLineHighlight: 'all',
                }}
              />
            </div>
            <div className="px-4 py-3 border-t border-audit-border flex items-center justify-between bg-[#0d1117]">
              <div className="text-xs text-audit-muted">
                ⚠️ 代码将在只读、无网络、资源受限的 Docker 容器中执行，最长 30 秒
              </div>
              <button
                onClick={handleSubmit}
                disabled={auditing || !code.trim()}
                className="flex items-center gap-2 px-6 py-2.5 rounded-xl bg-gradient-to-r from-[#238636] to-[#2ea043] hover:from-[#2ea043] hover:to-[#3fb950] text-white font-medium shadow-lg shadow-[#238636]/20 transition-all disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {auditing ? (
                  <><Loader2 className="w-4 h-4 animate-spin" /> 深度审计中...</>
                ) : (
                  <><Play className="w-4 h-4" /> 开始安全审计</>
                )}
              </button>
            </div>
          </div>

          {error && (
            <motion.div
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              className="mt-4 p-4 rounded-xl border border-red-500/40 bg-red-500/10 text-red-300 flex items-start gap-3"
            >
              <AlertTriangle className="w-5 h-5 flex-shrink-0 mt-0.5" />
              <div>
                <div className="font-semibold">审计失败</div>
                <div className="text-sm opacity-90 mt-1">{error}</div>
              </div>
            </motion.div>
          )}
        </div>

        <div className="space-y-6">
          <AnimatePresence>
            {auditing && status && (
              <motion.div
                initial={{ opacity: 0, scale: 0.98 }}
                animate={{ opacity: 1, scale: 1 }}
                exit={{ opacity: 0 }}
                className="bg-audit-panel rounded-2xl border border-audit-border p-5"
              >
                <div className="flex items-center justify-between mb-4">
                  <h3 className="font-bold text-white flex items-center gap-2">
                    <Loader2 className="w-4 h-4 animate-spin text-audit-accent" />
                    审计进度
                  </h3>
                  <span className="text-xs font-mono text-audit-muted">{sessionId?.slice(0,12)}</span>
                </div>

                <div className="mb-5">
                  <div className="flex items-center justify-between text-xs mb-2">
                    <span className="text-audit-muted">总体进度</span>
                    <span className="font-bold text-audit-accent">{currentProgress}%</span>
                  </div>
                  <div className="h-2 rounded-full bg-audit-border overflow-hidden">
                    <div
                      className="h-full rounded-full shimmer-bg transition-all duration-500"
                      style={{ width: `${currentProgress}%` }}
                    />
                  </div>
                </div>

                <div className="space-y-3">
                  {STEPS.map((step, i) => {
                    const active = i <= currentStepIdx
                    const done = STEPS.findIndex(s => s.key === status?.status) >= STEPS.indexOf(step)
                    return (
                      <div key={step.key} className={`flex items-center gap-3 transition-all ${active ? 'opacity-100' : 'opacity-40'}`}>
                        <div
                          className="w-8 h-8 rounded-lg flex items-center justify-center flex-shrink-0"
                          style={{
                            background: done ? `${step.color}20` : '#21262d',
                            color: done ? step.color : '#8b949e',
                            border: `1px solid ${done ? `${step.color}40` : '#30363d'}`,
                          }}
                        >
                          {step.key === status?.status && !done ? (
                            <Loader2 className="w-4 h-4 animate-spin" />
                          ) : (
                            <step.icon className="w-4 h-4" />
                          )}
                        </div>
                        <div className="flex-1 min-w-0">
                          <div className={`text-sm font-medium ${done ? 'text-white' : 'text-audit-muted'}`}>
                            {step.label}
                          </div>
                        </div>
                        {done && <CheckCircle2 className="w-4 h-4 text-green-500" />}
                      </div>
                    )
                  })}
                </div>

                {status?.message && (
                  <div className="mt-5 p-3 rounded-lg bg-black/30 border border-audit-border/60 text-sm text-audit-muted">
                    💬 {status.message}
                  </div>
                )}

                {status?.status === 'done' && status.report_id && (
                  <button
                    onClick={() => navigate(`/report/${status.report_id}`)}
                    className="mt-4 w-full flex items-center justify-center gap-2 py-2.5 rounded-xl bg-audit-accent/15 text-audit-accent font-medium ring-1 ring-audit-accent/30 hover:bg-audit-accent/25 transition"
                  >
                    <FileBarChart className="w-4 h-4" /> 查看完整审计报告 →
                  </button>
                )}
              </motion.div>
            )}
          </AnimatePresence>

          <div className="bg-audit-panel rounded-2xl border border-audit-border p-5 space-y-4">
            <h3 className="font-bold text-white flex items-center gap-2">
              <Server className="w-4 h-4 text-audit-accent" /> 架构说明
            </h3>
            <div className="space-y-3">
              <InfoRow
                icon={Container} color="#58a6ff"
                title="Docker隔离沙箱"
                desc="只读文件系统、无网络、内存512M、单CPU、PIDs限制"
              />
              <InfoRow
                icon={Code2} color="#bc8cff"
                title="多语言支持"
                desc={languages.map(l => l.name).join(' / ') || 'Python'}
              />
              <InfoRow
                icon={Brain} color="#f778ba"
                title="双LLM独立审计"
                desc="两个不同模型各自独立分析，最大程度减少漏报"
              />
              <InfoRow
                icon={RefreshCw} color="#d29922"
                title="交叉验证机制 + 一键修复"
                desc="共识漏洞直接确认，点击修复按钮自动生成补丁并二次验证"
              />
              <InfoRow
                icon={Terminal} color="#3fb950"
                title="动态行为采集"
                desc="系统调用、文件操作、网络访问、命令执行全链路追踪"
              />
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}

function FeatureBadge({ icon: Icon, color, text }) {
  return (
    <div className="flex items-center gap-2 px-3 py-2 rounded-lg bg-black/30 border border-audit-border/60 backdrop-blur">
      <Icon className="w-4 h-4" style={{ color }} />
      <span className="text-sm font-medium text-white/90">{text}</span>
    </div>
  )
}

function InfoRow({ icon: Icon, color, title, desc }) {
  return (
    <div className="flex gap-3 p-3 rounded-xl bg-black/20 border border-audit-border/40">
      <div
        className="w-9 h-9 rounded-lg flex items-center justify-center flex-shrink-0"
        style={{ background: `${color}15`, color }}
      >
        <Icon className="w-4 h-4" />
      </div>
      <div>
        <div className="text-sm font-semibold text-white">{title}</div>
        <div className="text-xs text-audit-muted mt-0.5">{desc}</div>
      </div>
    </div>
  )
}
