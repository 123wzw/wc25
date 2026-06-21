import { useState, useEffect } from 'react'
import { useParams, useNavigate, Link } from 'react-router-dom'
import axios from 'axios'
import {
  ArrowLeft, Loader2, AlertTriangle, FileDown,
  PieChart, BarChart3, Radar, Activity, Shield,
  CheckCircle2, XCircle, AlertCircle, Info, Wrench,
  X, GitPullRequest, Code, Copy, Check
} from 'lucide-react'
import {
  PieChart as RPie, Pie, Cell, ResponsiveContainer,
  BarChart, Bar, XAxis, YAxis, Tooltip, CartesianGrid,
  RadarChart as RRadar, PolarGrid, PolarAngleAxis, PolarRadiusAxis, Legend, Radar as RRadarLine,
  Legend as ReLegend
} from 'recharts'
import { motion, AnimatePresence } from 'framer-motion'

const SEV_COLORS = {
  critical: '#d73a49',
  high: '#e9960e',
  medium: '#d4a72c',
  low: '#218bff',
  info: '#8b949e',
}
const SEV_LABELS = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
  info: '提示',
}

const LANGUAGE_MONACO_MAP = {
  python: 'python',
  cpp: 'cpp',
  java: 'java',
  go: 'go',
}

export default function ReportView() {
  const { id } = useParams()
  const navigate = useNavigate()
  const [report, setReport] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [activeTab, setActiveTab] = useState('consolidated')
  const [logTab, setLogTab] = useState('stdout')

  const [repairModalOpen, setRepairModalOpen] = useState(false)
  const [repairTarget, setRepairTarget] = useState(null)
  const [repairLoading, setRepairLoading] = useState(false)
  const [repairResult, setRepairResult] = useState(null)
  const [repairTab, setRepairTab] = useState('diff')
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    loadReport()
  }, [id])

  const loadReport = async () => {
    setLoading(true)
    setError(null)
    try {
      const resp = await axios.get(`/api/audit/any/report`)
      let matched = resp.data
      if (!matched || matched.report_id !== id) {
        try {
          const listResp = await axios.get('/api/reports?limit=50')
          const hit = listResp.data?.find(r => r.report_id === id)
          if (!hit) throw new Error('报告不存在')
        } catch {}
        const jsonResp = await axios.get(`/api/reports/${id}/download?format=json`)
        setReport(jsonResp.data)
        setLoading(false)
        return
      }
      setReport(resp.data)
    } catch (e) {
      try {
        const jsonResp = await axios.get(`/api/reports/${id}/download?format=json`)
        setReport(jsonResp.data)
      } catch (err) {
        setError(`加载失败: ${err.message}`)
      }
    } finally {
      setLoading(false)
    }
  }

  const downloadFile = async (format) => {
    const a = document.createElement('a')
    a.href = `/api/reports/${id}/download?format=${format}`
    a.download = `audit-report-${id}.${format}`
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
  }

  const handleStartRepair = async (v) => {
    setRepairTarget(v)
    setRepairModalOpen(true)
    setRepairResult(null)
    setRepairTab('diff')
    setRepairLoading(true)

    try {
      const resp = await axios.post('/api/repair', {
        report_id: id,
        vuln_id: v.id,
      })
      setRepairResult(resp.data)
    } catch (e) {
      setRepairResult({
        success: false,
        message: `修复失败: ${e.response?.data?.detail || e.message}`,
        llm_explanation: '',
        diff_patch: '',
        fixed_code: '',
        original_code: '',
      })
    } finally {
      setRepairLoading(false)
    }
  }

  const copyFixedCode = async () => {
    if (!repairResult?.fixed_code) return
    try {
      await navigator.clipboard.writeText(repairResult.fixed_code)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch {}
  }

  const applyToEditor = () => {
    // 把修复后的代码写入localStorage并跳转首页，让用户可以直接应用
    if (repairResult?.fixed_code && report?.language) {
      try {
        localStorage.setItem('audit-prefill-code', repairResult.fixed_code)
        localStorage.setItem('audit-prefill-lang', report.language)
      } catch {}
    }
    navigate('/')
  }

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-32">
        <Loader2 className="w-12 h-12 animate-spin text-audit-accent mb-4" />
        <div className="text-audit-muted">正在加载报告 #{id}...</div>
      </div>
    )
  }

  if (error && !report) {
    return (
      <div className="bg-audit-panel rounded-2xl border border-audit-border p-10 text-center">
        <AlertTriangle className="w-12 h-12 text-red-500 mx-auto mb-4" />
        <h3 className="text-xl font-bold text-white mb-2">加载失败</h3>
        <p className="text-audit-muted mb-6">{error}</p>
        <div className="flex justify-center gap-3">
          <button onClick={loadReport} className="px-5 py-2 rounded-lg bg-audit-accent/15 text-audit-accent ring-1 ring-audit-accent/30 hover:bg-audit-accent/25">重试</button>
          <button onClick={() => navigate('/')} className="px-5 py-2 rounded-lg bg-audit-border/50 text-audit-text hover:bg-audit-border">返回首页</button>
          <a href={`/api/reports/${id}/download?format=html`} target="_blank" className="px-5 py-2 rounded-lg bg-green-600/80 text-white hover:bg-green-600">直接打开HTML报告</a>
        </div>
      </div>
    )
  }

  if (!report) return null

  const r = report
  const riskScore = r.risk_score || 0
  const sevCounts = r.charts_data?.severity || {}
  const catCounts = r.charts_data?.category || {}
  const consolidated = r.consolidated_vulns || []
  const language = r.language || 'python'

  const pieData = [
    { name: '严重', value: sevCounts.critical || 0, color: SEV_COLORS.critical },
    { name: '高危', value: sevCounts.high || 0, color: SEV_COLORS.high },
    { name: '中危', value: sevCounts.medium || 0, color: SEV_COLORS.medium },
    { name: '低危', value: sevCounts.low || 0, color: SEV_COLORS.low },
    { name: '提示', value: sevCounts.info || 0, color: SEV_COLORS.info },
  ].filter(d => d.value > 0)

  const catData = Object.entries(catCounts || {})
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([name, value]) => ({ name, value }))

  const sevKeys = ['critical', 'high', 'medium', 'low', 'info']
  const radarData = sevKeys.map(k => {
    const aCount = (r.llm_analysis_a?.vulnerabilities || []).filter(v => v.severity === k).length
    const bCount = (r.llm_analysis_b?.vulnerabilities || []).filter(v => v.severity === k).length
    return {
      subject: SEV_LABELS[k],
      [r.llm_analysis_a?.model_name?.slice(0, 10) || '模型A']: aCount,
      [r.llm_analysis_b?.model_name?.slice(0, 10) || '模型B']: bCount,
    }
  })

  const riskLabel = riskScore >= 7 ? { text: `极高 ${riskScore}/10`, cls: 'bg-red-600', txt: 'text-red-400' } :
                    riskScore >= 4 ? { text: `高危 ${riskScore}/10`, cls: 'bg-orange-500', txt: 'text-orange-400' } :
                    riskScore >= 2 ? { text: `中危 ${riskScore}/10`, cls: 'bg-yellow-500', txt: 'text-yellow-400' } :
                                     { text: `低危 ${riskScore}/10`, cls: 'bg-green-600', txt: 'text-green-400' }

  return (
    <div className="space-y-6 relative">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <button onClick={() => navigate('/')} className="flex items-center gap-2 px-4 py-2 rounded-lg text-audit-muted hover:text-audit-text hover:bg-audit-border/40 transition">
          <ArrowLeft className="w-4 h-4" /> 返回工作台
        </button>
        <div className="flex items-center gap-3">
          {language && (
            <span className="text-xs px-2 py-1 rounded bg-purple-500/20 text-purple-300 border border-purple-500/30">
              语言: {language.toUpperCase()}
            </span>
          )}
          <div className="flex gap-2">
            <button onClick={() => downloadFile('html')} className="flex items-center gap-2 px-4 py-2 rounded-lg bg-audit-accent/15 text-audit-accent ring-1 ring-audit-accent/30 hover:bg-audit-accent/25 transition">
              <FileDown className="w-4 h-4" /> 下载 HTML
            </button>
            <button onClick={() => downloadFile('json')} className="flex items-center gap-2 px-4 py-2 rounded-lg bg-audit-border/50 text-audit-text hover:bg-audit-border transition">
              <FileDown className="w-4 h-4" /> 下载 JSON
            </button>
            <a href={`/api/reports/${id}/download?format=html`} target="_blank" className="flex items-center gap-2 px-4 py-2 rounded-lg bg-gradient-to-r from-green-600 to-green-500 text-white font-medium shadow-lg shadow-green-600/20 hover:from-green-500 hover:to-green-400 transition">
              在新窗口打开
            </a>
          </div>
        </div>
      </div>

      <motion.div
        initial={{ opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        className="rounded-2xl p-8 bg-gradient-to-br from-[#161b22] via-[#1c2333] to-[#231b2e] border border-audit-border glow-border relative overflow-hidden"
      >
        <div className="absolute inset-0 opacity-30 pointer-events-none"
          style={{
            backgroundImage: `radial-gradient(circle at 20% 20%, rgba(88,166,255,0.25), transparent 40%), radial-gradient(circle at 80% 80%, ${riskLabel.txt.includes('red') ? 'rgba(215,58,73,0.25)' : 'rgba(63,185,80,0.2)'}, transparent 40%)`
          }}
        />
        <div className="relative z-10 flex flex-col md:flex-row md:items-start md:justify-between gap-6">
          <div>
            <div className="flex items-center gap-3 mb-3 flex-wrap">
              <h2 className="text-2xl md:text-3xl font-bold text-white">🛡️ 代码安全审计报告</h2>
              <span className={`px-3 py-1 rounded-full text-white font-bold ${riskLabel.cls}`}>⚡ {riskLabel.text}</span>
            </div>
            <div className="flex flex-wrap gap-2 text-xs mb-4">
              <span className="px-2 py-1 rounded bg-audit-border/50 text-audit-muted">报告ID: {r.report_id}</span>
              <span className="px-2 py-1 rounded bg-audit-border/50 text-audit-muted">时间: {r.timestamp}</span>
              <span className="px-2 py-1 rounded bg-audit-border/50 text-audit-muted">SHA256: {r.code_hash}</span>
            </div>
            <div className="text-gray-300 bg-black/30 border-l-4 border-audit-accent p-4 rounded-lg max-w-3xl">
              📋 <strong className="text-white">总体评估：</strong>{r.overall_summary}
            </div>
          </div>

          <div className="grid grid-cols-3 gap-3 w-full md:w-auto min-w-[360px]">
            <Stat icon={Shield} label="确认漏洞" value={r.charts_data?.confirmed_count || 0} color="#3fb950" />
            <Stat icon={AlertCircle} label="模型A独有" value={(r.cross_validation?.model_a_only || []).length} color="#58a6ff" />
            <Stat icon={AlertTriangle} label="模型B独有" value={(r.cross_validation?.model_b_only || []).length} color="#f778ba" />
            <Stat label="沙箱时长" value={`${(r.sandbox?.duration_ms || 0)/1000}s`} color="#d29922" />
            <Stat label="总漏洞数" value={consolidated.length} color="#bc8cff" />
            <Stat label="退出码" value={r.sandbox?.exit_code ?? 'N/A'} color={(r.sandbox?.exit_code ?? 1) === 0 ? '#3fb950' : '#f85149'} />
          </div>
        </div>
      </motion.div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <ChartCard title="漏洞严重程度分布" icon={PieChart}>
          <ResponsiveContainer width="100%" height={320}>
            <RPie>
              <Pie
                data={pieData.length ? pieData : [{ name: '无', value: 1, color: '#30363d' }]}
                dataKey="value"
                nameKey="name"
                cx="50%"
                cy="50%"
                innerRadius={70}
                outerRadius={110}
                label={({ name, percent, value }) => value > 0 ? `${name} ${(percent*100).toFixed(0)}% (${value})` : ''}
                labelLine={false}
              >
                {pieData.length ? pieData.map((entry, i) => <Cell key={i} fill={entry.color} />) : <Cell fill="#30363d" />}
              </Pie>
              <Tooltip contentStyle={{ background: '#161b22', border: '1px solid #30363d', borderRadius: 8, color: '#c9d1d9' }} />
              <ReLegend />
            </RPie>
          </ResponsiveContainer>
        </ChartCard>

        <ChartCard title="漏洞类型分布 Top 10" icon={BarChart3}>
          <ResponsiveContainer width="100%" height={320}>
            <BarChart data={catData.length ? catData : [{ name: '无', value: 0 }]} layout="vertical">
              <CartesianGrid strokeDasharray="3 3" stroke="#30363d" horizontal={false} />
              <XAxis type="number" stroke="#8b949e" allowDecimals={false} />
              <YAxis type="category" dataKey="name" stroke="#8b949e" width={110} />
              <Tooltip contentStyle={{ background: '#161b22', border: '1px solid #30363d', borderRadius: 8, color: '#c9d1d9' }} />
              <Bar dataKey="value" radius={[0, 6, 6, 0]} barSize={18}>
                {(catData.length ? catData : []).map((e, i) => (
                  <Cell key={i} fill={['#58a6ff', '#f778ba', '#bc8cff', '#d29922', '#3fb950', '#79c0ff', '#ffa657', '#d2a8ff', '#56d4dd', '#ff7b72'][i % 10]} />
                ))}
                {!catData.length && <Cell fill="#30363d" />}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </ChartCard>

        <ChartCard title={`双模型对比：${r.llm_analysis_a?.model_name || '模型A'} vs ${r.llm_analysis_b?.model_name || '模型B'}`} icon={Radar}>
          <ResponsiveContainer width="100%" height={320}>
            <RRadarChart data={radarData}>
              <PolarGrid stroke="#30363d" />
              <PolarAngleAxis dataKey="subject" stroke="#c9d1d9" />
              <PolarRadiusAxis stroke="#8b949e" />
              <RRadarLine name={r.llm_analysis_a?.model_name?.slice(0, 12) || '模型A'} dataKey={r.llm_analysis_a?.model_name?.slice(0, 10) || '模型A'} stroke="#58a6ff" fill="#58a6ff" fillOpacity={0.25} />
              <RRadarLine name={r.llm_analysis_b?.model_name?.slice(0, 12) || '模型B'} dataKey={r.llm_analysis_b?.model_name?.slice(0, 10) || '模型B'} stroke="#f778ba" fill="#f778ba" fillOpacity={0.25} />
              <Legend wrapperStyle={{ color: '#c9d1d9' }} />
              <Tooltip contentStyle={{ background: '#161b22', border: '1px solid #30363d', borderRadius: 8, color: '#c9d1d9' }} />
            </RRadarChart>
          </ResponsiveContainer>
        </ChartCard>

        <ChartCard title="沙箱动态行为" icon={Activity}>
          <div className="grid grid-cols-5 gap-2 mb-4">
            <MiniStat label="执行" value={`${(r.sandbox?.duration_ms || 0)/1000}s`} />
            <MiniStat label="Stdout" value={(r.sandbox?.stdout || []).length} />
            <MiniStat label="Stderr" value={(r.sandbox?.stderr || []).length} color="#f85149" />
            <MiniStat label="Syscall" value={(r.sandbox?.syscalls || []).length} color="#d29922" />
            <MiniStat label="文件" value={(r.sandbox?.file_access || []).length} color="#58a6ff" />
          </div>
          <div className="text-xs text-audit-muted mb-3">
            {r.sandbox?.compile_error ? (
              <span className="text-red-400">⛔ 编译错误: {r.sandbox.compile_error.slice(0, 120)}</span>
            ) : r.sandbox?.timeout ? (
              '⚠️ 执行超时，可能存在死循环或资源耗尽'
            ) : r.sandbox?.exit_code === 0 ? (
              '✅ 正常退出'
            ) : (
              `❌ 异常退出 (code=${r.sandbox?.exit_code})`
            )}
          </div>
          <div className="h-[180px] overflow-auto bg-black/40 rounded-lg p-3 font-mono text-xs space-y-1">
            {[...(r.sandbox?.stdout || []).slice(0, 30).map(e => ({ ...e, _type: 'stdout' })),
              ...(r.sandbox?.stderr || []).slice(0, 30).map(e => ({ ...e, _type: 'stderr' })),
              ...(r.sandbox?.syscalls || []).slice(0, 20).map(e => ({ ...e, _type: 'syscall' }))].map((e, i) => (
              <div key={i}>
                <span className="text-gray-500">[{e._type}:{e.type}]</span>{' '}
                <span className={e._type === 'stderr' || e._type === 'syscall' ? 'text-red-300' : 'text-green-300'}>
                  {(e.content || '').slice(0, 120)}
                </span>
              </div>
            ))}
            {!r.sandbox?.stdout?.length && !r.sandbox?.stderr?.length && !r.sandbox?.syscalls?.length && (
              <div className="text-gray-500 italic">（无行为日志输出）</div>
            )}
          </div>
        </ChartCard>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <CrossStatCard color="#3fb950" title="✅ 两模型交叉确认" count={r.charts_data?.confirmed_count || 0} desc="两模型独立发现并一致认定的漏洞，可信度最高" />
        <CrossStatCard color="#58a6ff" title="🔵 仅模型A发现" count={(r.cross_validation?.model_a_only || []).length} desc={`仅由 ${r.llm_analysis_a?.model_name || '模型A'} 单独报告`} />
        <CrossStatCard color="#f778ba" title="🔴 仅模型B发现" count={(r.cross_validation?.model_b_only || []).length} desc={`仅由 ${r.llm_analysis_b?.model_name || '模型B'} 单独报告`} />
      </div>

      {(r.cross_validation?.disagreements || []).length > 0 && (
        <div className="bg-audit-panel rounded-2xl border border-audit-border p-5">
          <h3 className="font-bold text-white mb-3 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-yellow-500" /> 模型意见分歧 ({r.cross_validation.disagreements.length}项)
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-audit-border text-audit-muted text-xs">
                  <th className="text-left p-3">漏洞标题</th>
                  <th className="text-left p-3">类型</th>
                  <th className="text-center p-3">模型A评级</th>
                  <th className="text-center p-3">模型B评级</th>
                  <th className="text-left p-3">说明</th>
                </tr>
              </thead>
              <tbody>
                {r.cross_validation.disagreements.map((d, i) => (
                  <tr key={i} className="border-b border-audit-border/60 hover:bg-audit-border/20">
                    <td className="p-3 text-white">{d.title}</td>
                    <td className="p-3 text-audit-muted">{d.category}</td>
                    <td className="p-3 text-center"><SevBadge severity={d.severity_a} /></td>
                    <td className="p-3 text-center"><SevBadge severity={d.severity_b} /></td>
                    <td className="p-3 text-xs text-audit-muted">{d.note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="bg-audit-panel rounded-2xl border border-audit-border overflow-hidden">
        <div className="px-5 py-4 border-b border-audit-border flex items-center gap-2 flex-wrap">
          <TabBtn active={activeTab === 'consolidated'} onClick={() => setActiveTab('consolidated')}>
            📌 合并漏洞清单 ({consolidated.length})
          </TabBtn>
          <TabBtn active={activeTab === 'model_a'} onClick={() => setActiveTab('model_a')}>
            🧠 {r.llm_analysis_a?.model_name?.slice(0, 14) || '模型A'} ({(r.llm_analysis_a?.vulnerabilities || []).length})
          </TabBtn>
          <TabBtn active={activeTab === 'model_b'} onClick={() => setActiveTab('model_b')}>
            🧠 {r.llm_analysis_b?.model_name?.slice(0, 14) || '模型B'} ({(r.llm_analysis_b?.vulnerabilities || []).length})
          </TabBtn>
          <TabBtn active={activeTab === 'code'} onClick={() => setActiveTab('code')}>
            📝 源代码
          </TabBtn>
        </div>

        <div className="p-5">
          <AnimatePresence mode="wait">
            {activeTab === 'consolidated' && (
              <motion.div key="c" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
                {consolidated.length ? (
                  <div className="space-y-3">
                    {consolidated.map((v, i) => <VulnCard key={v.id} v={v} index={i + 1} onRepair={handleStartRepair} />)}
                  </div>
                ) : (
                  <EmptyState icon={CheckCircle2} title="未发现高置信度漏洞" desc="两个模型均未报告可信漏洞，或所有可疑项置信度低于 0.6。" />
                )}
              </motion.div>
            )}

            {activeTab === 'model_a' && (
              <motion.div key="ma" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
                <div className="mb-4 p-4 rounded-xl bg-audit-accent/10 border border-audit-accent/30">
                  <div className="flex justify-between items-center mb-2">
                    <h4 className="font-bold text-white">模型摘要 · {r.llm_analysis_a?.model_name}</h4>
                    <span className="text-xs text-audit-muted">耗时 {r.llm_analysis_a?.analysis_time_ms || 0}ms</span>
                  </div>
                  <p className="text-sm text-audit-text">{r.llm_analysis_a?.summary}</p>
                  {r.llm_analysis_a?.execution_notes && (
                    <p className="text-sm text-blue-300 mt-2">💬 {r.llm_analysis_a.execution_notes}</p>
                  )}
                </div>
                <div className="space-y-3">
                  {(r.llm_analysis_a?.vulnerabilities || []).map((v, i) => <VulnCard key={v.id} v={v} index={i + 1} onRepair={handleStartRepair} />)}
                  {!(r.llm_analysis_a?.vulnerabilities || []).length && (
                    <EmptyState icon={CheckCircle2} title="模型A未报告漏洞" />
                  )}
                </div>
              </motion.div>
            )}

            {activeTab === 'model_b' && (
              <motion.div key="mb" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
                <div className="mb-4 p-4 rounded-xl bg-pink-500/10 border border-pink-500/30">
                  <div className="flex justify-between items-center mb-2">
                    <h4 className="font-bold text-white">模型摘要 · {r.llm_analysis_b?.model_name}</h4>
                    <span className="text-xs text-audit-muted">耗时 {r.llm_analysis_b?.analysis_time_ms || 0}ms</span>
                  </div>
                  <p className="text-sm text-audit-text">{r.llm_analysis_b?.summary}</p>
                  {r.llm_analysis_b?.execution_notes && (
                    <p className="text-sm text-pink-300 mt-2">💬 {r.llm_analysis_b.execution_notes}</p>
                  )}
                </div>
                <div className="space-y-3">
                  {(r.llm_analysis_b?.vulnerabilities || []).map((v, i) => <VulnCard key={v.id} v={v} index={i + 1} onRepair={handleStartRepair} />)}
                  {!(r.llm_analysis_b?.vulnerabilities || []).length && (
                    <EmptyState icon={CheckCircle2} title="模型B未报告漏洞" />
                  )}
                </div>
              </motion.div>
            )}

            {activeTab === 'code' && (
              <motion.div key="code" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
                <pre className="bg-[#010409] p-5 rounded-xl border border-audit-border overflow-auto max-h-[600px] text-xs font-mono text-[#d0d7de] whitespace-pre-wrap">
                  {r.code_preview}
                </pre>
              </motion.div>
            )}
          </AnimatePresence>
        </div>
      </div>

      {/* 修复弹窗 */}
      <AnimatePresence>
        {repairModalOpen && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-sm"
            onClick={() => !repairLoading && setRepairModalOpen(false)}
          >
            <motion.div
              initial={{ scale: 0.95, y: 20 }}
              animate={{ scale: 1, y: 0 }}
              exit={{ scale: 0.95, y: 20 }}
              onClick={(e) => e.stopPropagation()}
              className="bg-audit-panel rounded-2xl border border-audit-border shadow-2xl w-full max-w-5xl max-h-[90vh] overflow-hidden flex flex-col"
            >
              <div className="px-6 py-4 border-b border-audit-border flex items-center justify-between bg-[#0d1117]">
                <div className="flex items-center gap-3">
                  <Wrench className="w-5 h-5 text-audit-accent" />
                  <h3 className="text-lg font-bold text-white">
                    一键修复：{repairTarget?.title || '漏洞'}
                  </h3>
                  <SevBadge severity={repairTarget?.severity} />
                </div>
                <button
                  onClick={() => !repairLoading && setRepairModalOpen(false)}
                  disabled={repairLoading}
                  className="p-1.5 rounded-md text-audit-muted hover:text-white hover:bg-audit-border/40 transition disabled:opacity-40"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>

              <div className="flex-1 overflow-auto">
                {repairLoading && (
                  <div className="py-24 flex flex-col items-center justify-center gap-4">
                    <Loader2 className="w-12 h-12 animate-spin text-audit-accent" />
                    <div className="text-white text-lg">正在调用AI生成修复补丁...</div>
                    <div className="text-audit-muted text-sm">
                      生成补丁 → 注入沙箱二次验证 → 检查是否引入新漏洞
                    </div>
                  </div>
                )}

                {!repairLoading && repairResult && (
                  <div className="p-6 space-y-5">
                    <div className={`p-4 rounded-xl border ${repairResult.success ? 'bg-green-500/10 border-green-500/30' : 'bg-red-500/10 border-red-500/30'}`}>
                      <div className="flex items-start gap-3">
                        {repairResult.success ? (
                          <CheckCircle2 className="w-6 h-6 text-green-400 flex-shrink-0 mt-0.5" />
                        ) : (
                          <XCircle className="w-6 h-6 text-red-400 flex-shrink-0 mt-0.5" />
                        )}
                        <div>
                          <div className="font-bold text-white">
                            {repairResult.success ? '修复成功通过验证 ✅' : '修复未通过验证 ⚠️'}
                          </div>
                          <div className="text-sm text-audit-text mt-1">{repairResult.message}</div>
                        </div>
                      </div>
                    </div>

                    {repairResult.llm_explanation && (
                      <div className="p-4 rounded-xl bg-audit-accent/10 border border-audit-accent/30">
                        <div className="text-sm font-bold text-white mb-2 flex items-center gap-2">
                          <Brain className="w-4 h-4" /> AI修复说明
                        </div>
                        <p className="text-sm text-audit-text whitespace-pre-wrap leading-relaxed">{repairResult.llm_explanation}</p>
                      </div>
                    )}

                    <div className="flex gap-2 border-b border-audit-border">
                      <TabBtn active={repairTab === 'diff'} onClick={() => setRepairTab('diff')}>
                        <GitPullRequest className="w-3.5 h-3.5" /> 差异对比 (Unified Diff)
                      </TabBtn>
                      <TabBtn active={repairTab === 'fixed'} onClick={() => setRepairTab('fixed')}>
                        <Code className="w-3.5 h-3.5" /> 修复后完整代码
                      </TabBtn>
                      {repairResult.validation && (repairResult.validation.exit_code !== undefined || repairResult.validation.compile_error) && (
                        <TabBtn active={repairTab === 'validation'} onClick={() => setRepairTab('validation')}>
                          <Shield className="w-3.5 h-3.5" /> 沙箱验证日志
                        </TabBtn>
                      )}
                      {(repairResult.new_vulns_found || []).length > 0 && (
                        <TabBtn active={repairTab === 'newvulns'} onClick={() => setRepairTab('newvulns')}>
                          <AlertTriangle className="w-3.5 h-3.5 text-red-400" /> 新引入风险 ({repairResult.new_vulns_found.length})
                        </TabBtn>
                      )}
                    </div>

                    {repairTab === 'diff' && (
                      <div className="bg-[#010409] rounded-xl border border-audit-border overflow-hidden">
                        <div className="px-4 py-2 bg-[#0d1117] border-b border-audit-border text-xs text-audit-muted flex items-center justify-between">
                          <span>修复补丁（Unified Diff）</span>
                          {repairResult.diff_patch && (
                            <button
                              onClick={() => navigator.clipboard?.writeText(repairResult.diff_patch)}
                              className="flex items-center gap-1 px-2 py-1 rounded hover:bg-audit-border/40 text-audit-text"
                            >
                              <Copy className="w-3 h-3" /> 复制补丁
                            </button>
                          )}
                        </div>
                        <pre className="p-4 text-xs font-mono whitespace-pre-wrap overflow-auto max-h-[480px] text-[#d0d7de]">
{repairResult.diff_patch || '（无代码差异）'}
                        </pre>
                      </div>
                    )}

                    {repairTab === 'fixed' && (
                      <div className="bg-[#010409] rounded-xl border border-audit-border overflow-hidden">
                        <div className="px-4 py-2 bg-[#0d1117] border-b border-audit-border text-xs text-audit-muted flex items-center justify-between">
                          <span>修复后完整代码 ({language})</span>
                          <div className="flex gap-2">
                            <button
                              onClick={copyFixedCode}
                              className="flex items-center gap-1 px-2 py-1 rounded hover:bg-audit-border/40 text-audit-text"
                            >
                              {copied ? <Check className="w-3 h-3 text-green-400" /> : <Copy className="w-3 h-3" />}
                              {copied ? '已复制' : '复制代码'}
                            </button>
                            <button
                              onClick={applyToEditor}
                              className="flex items-center gap-1 px-2 py-1 rounded bg-audit-accent/15 text-audit-accent ring-1 ring-audit-accent/30 hover:bg-audit-accent/25"
                            >
                              <Wrench className="w-3 h-3" /> 应用到编辑器
                            </button>
                          </div>
                        </div>
                        <pre className="p-4 text-xs font-mono whitespace-pre-wrap overflow-auto max-h-[480px] text-[#d0d7de]">
{repairResult.fixed_code || '（修复代码未生成）'}
                        </pre>
                      </div>
                    )}

                    {repairTab === 'validation' && repairResult.validation && (
                      <div className="space-y-3">
                        <div className="grid grid-cols-4 gap-3">
                          <MiniStat label="退出码" value={repairResult.validation.exit_code ?? 'N/A'} color={(repairResult.validation.exit_code ?? 1) === 0 ? '#3fb950' : '#f85149'} />
                          <MiniStat label="沙箱耗时" value={`${(repairResult.validation.duration_ms || 0) / 1000}s`} />
                          <MiniStat label="编译错误" value={repairResult.validation.compile_error ? '有' : '无'} color={repairResult.validation.compile_error ? '#f85149' : '#3fb950'} />
                          <MiniStat label="超时" value={repairResult.validation.timeout ? '是' : '否'} color={repairResult.validation.timeout ? '#f85149' : '#3fb950'} />
                        </div>
                        {repairResult.validation.compile_error && (
                          <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/30">
                            <div className="text-xs font-bold text-red-300 mb-1">编译错误详情</div>
                            <pre className="text-xs font-mono text-red-200 whitespace-pre-wrap">{repairResult.validation.compile_error}</pre>
                          </div>
                        )}
                        <div className="bg-[#010409] rounded-xl border border-audit-border p-4 max-h-[360px] overflow-auto">
                          <div className="text-xs font-bold text-audit-muted mb-2">Stderr / 运行日志</div>
                          <div className="font-mono text-xs space-y-1">
                            {(repairResult.validation.stderr || []).slice(0, 100).map((e, i) => (
                              <div key={i} className="text-red-300">
                                <span className="text-gray-500">[{e.type}]</span> {e.content?.slice(0, 200)}
                              </div>
                            ))}
                            {(repairResult.validation.stdout || []).slice(0, 50).map((e, i) => (
                              <div key={`o${i}`} className="text-green-300">
                                <span className="text-gray-500">[stdout]</span> {e.content?.slice(0, 200)}
                              </div>
                            ))}
                            {!repairResult.validation.stderr?.length && !repairResult.validation.stdout?.length && (
                              <div className="text-gray-500 italic">（无日志输出）</div>
                            )}
                          </div>
                        </div>
                      </div>
                    )}

                    {repairTab === 'newvulns' && (repairResult.new_vulns_found || []).length > 0 && (
                      <div className="space-y-3">
                        <div className="text-sm text-audit-muted">
                          修复后代码重新进行了单模型审计，发现以下高置信度新漏洞（与原漏洞指纹不同），请人工复核：
                        </div>
                        {repairResult.new_vulns_found.map((v, i) => (
                          <VulnCard key={v.id} v={v} index={i + 1} compact />
                        ))}
                      </div>
                    )}

                    {repairResult.new_audit_summary && (
                      <div className="p-3 rounded-lg bg-black/30 border border-audit-border/60 text-sm text-audit-text">
                        <strong className="text-white">AI复核摘要：</strong> {repairResult.new_audit_summary}
                      </div>
                    )}
                  </div>
                )}
              </div>

              {!repairLoading && repairResult && (
                <div className="px-6 py-4 border-t border-audit-border bg-[#0d1117] flex items-center justify-end gap-3">
                  <button
                    onClick={() => setRepairModalOpen(false)}
                    className="px-4 py-2 rounded-lg text-audit-muted hover:text-white hover:bg-audit-border/40 transition"
                  >
                    关闭
                  </button>
                  {repairResult.fixed_code && (
                    <button
                      onClick={applyToEditor}
                      className="flex items-center gap-2 px-5 py-2 rounded-lg bg-gradient-to-r from-[#238636] to-[#2ea043] hover:from-[#2ea043] hover:to-[#3fb950] text-white font-medium shadow-lg shadow-[#238636]/20 transition"
                    >
                      <Wrench className="w-4 h-4" /> 应用到工作台并重新审计
                    </button>
                  )}
                </div>
              )}
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  )
}

function Stat({ icon: Icon, label, value, color }) {
  return (
    <div className="bg-black/30 border border-audit-border/60 rounded-xl p-3 text-center">
      {Icon && <Icon className="w-4 h-4 mx-auto mb-1" style={{ color }} />}
      <div className="text-2xl font-bold text-white">{value}</div>
      <div className="text-xs text-audit-muted mt-0.5">{label}</div>
    </div>
  )
}

function MiniStat({ label, value, color }) {
  return (
    <div className="bg-black/30 rounded-lg p-2 text-center border border-audit-border/40">
      <div className="text-lg font-bold" style={{ color: color || '#f0f6fc' }}>{value}</div>
      <div className="text-[10px] text-audit-muted">{label}</div>
    </div>
  )
}

function ChartCard({ title, icon: Icon, children }) {
  return (
    <div className="bg-audit-panel rounded-2xl border border-audit-border p-5">
      <h3 className="font-bold text-white mb-4 flex items-center gap-2">
        {Icon && <Icon className="w-4 h-4 text-audit-accent" />}
        {title}
      </h3>
      {children}
    </div>
  )
}

function CrossStatCard({ color, title, count, desc }) {
  return (
    <div
      className="rounded-2xl p-5 border transition hover:scale-[1.02]"
      style={{
        background: `linear-gradient(135deg, ${color}12 0%, #161b22 100%)`,
        borderColor: `${color}40`,
      }}
    >
      <div className="text-4xl font-bold mb-2" style={{ color }}>{count}</div>
      <div className="font-semibold text-white text-sm">{title}</div>
      <div className="text-xs text-audit-muted mt-1">{desc}</div>
    </div>
  )
}

function TabBtn({ active, onClick, children }) {
  return (
    <button
      onClick={onClick}
      className={`px-4 py-2 rounded-lg text-sm font-medium transition-all flex items-center gap-2 ${
        active
          ? 'bg-audit-accent/15 text-audit-accent ring-1 ring-audit-accent/30'
          : 'text-audit-muted hover:text-audit-text hover:bg-audit-border/40'
      }`}
    >
      {children}
    </button>
  )
}

function SevBadge({ severity }) {
  const s = (severity || 'info').toLowerCase()
  const color = SEV_COLORS[s] || '#8b949e'
  const label = SEV_LABELS[s] || s
  return (
    <span
      className="inline-block px-2 py-0.5 rounded text-xs font-bold text-white"
      style={{ background: color }}
    >
      {label}
    </span>
  )
}

function VulnCard({ v, index, onRepair, compact }) {
  const s = v.severity || 'info'
  const color = SEV_COLORS[s] || '#8b949e'
  return (
    <div className="rounded-xl border border-audit-border bg-[#0d1117] p-4 hover:border-audit-accent transition">
      <div className="flex items-start justify-between gap-4 flex-wrap">
        <div className="flex-1 min-w-0">
          <h4 className="font-bold text-white">
            <span className="text-audit-muted mr-2">#{index}</span>
            {v.title}
          </h4>
          <div className="mt-1 flex items-center gap-2 flex-wrap text-xs">
            <span className="text-audit-muted">{v.category}</span>
            {v.line_start && <span className="text-audit-muted">行 {v.line_start}{v.line_end ? '-' + v.line_end : ''}</span>}
            {v.cwe && <a className="text-cyan-400 hover:underline" href={`https://cwe.mitre.org/data/definitions/${(v.cwe || '').split('-')[1]}.html`} target="_blank" rel="noreferrer">{v.cwe}</a>}
            {v.owasp && <span className="text-purple-400">{v.owasp}</span>}
          </div>
        </div>
        <div className="flex items-center gap-3 flex-shrink-0">
          <SevBadge severity={s} />
          <span className="text-xs text-audit-muted whitespace-nowrap">
            置信 {Math.round((v.confidence || 0) * 100)}%
          </span>
          {onRepair && (s === 'critical' || s === 'high' || s === 'medium') && (
            <button
              onClick={() => onRepair(v)}
              className="flex items-center gap-1 px-2.5 py-1 rounded-md bg-audit-accent/15 text-audit-accent text-xs font-medium ring-1 ring-audit-accent/30 hover:bg-audit-accent/25 transition"
            >
              <Wrench className="w-3.5 h-3.5" /> 一键修复
            </button>
          )}
        </div>
      </div>
      <p className="mt-3 text-sm text-audit-text leading-relaxed">{v.description}</p>
      {v.code_snippet && !compact && (
        <pre className="mt-3 bg-black/40 p-3 rounded-lg text-xs overflow-x-auto text-orange-200 whitespace-pre-wrap">
          {v.code_snippet}
        </pre>
      )}
      {v.remediation && !compact && (
        <div className="mt-3 text-sm text-blue-300 p-3 rounded-lg bg-blue-500/10 border border-blue-500/20">
          <strong>🔧 修复建议：</strong>{v.remediation}
        </div>
      )}
    </div>
  )
}

function EmptyState({ icon: Icon, title, desc }) {
  return (
    <div className="py-16 text-center">
      {Icon && <Icon className="w-12 h-12 mx-auto mb-4 text-green-500" />}
      <h4 className="text-xl font-bold text-white mb-2">{title}</h4>
      {desc && <p className="text-audit-muted">{desc}</p>}
    </div>
  )
}
