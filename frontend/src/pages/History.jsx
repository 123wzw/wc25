import { useState, useEffect } from 'react'
import { Link } from 'react-router-dom'
import axios from 'axios'
import {
  Clock, Loader2, AlertTriangle, FileBarChart,
  ChevronRight, Shield, Search, Filter
} from 'lucide-react'

const riskColor = (score) => {
  if (score >= 7) return { bg: 'bg-red-600', text: 'text-red-400', label: `极高 ${score}/10` }
  if (score >= 4) return { bg: 'bg-orange-500', text: 'text-orange-400', label: `高危 ${score}/10` }
  if (score >= 2) return { bg: 'bg-yellow-500', text: 'text-yellow-400', label: `中危 ${score}/10` }
  return { bg: 'bg-green-600', text: 'text-green-400', label: `低危 ${score}/10` }
}

export default function History() {
  const [reports, setReports] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [query, setQuery] = useState('')
  const [minRisk, setMinRisk] = useState(0)

  useEffect(() => { load() }, [])

  const load = async () => {
    setLoading(true)
    setError(null)
    try {
      const resp = await axios.get('/api/reports?limit=100')
      setReports(resp.data || [])
    } catch (e) {
      setError(e.message)
    } finally {
      setLoading(false)
    }
  }

  const filtered = reports.filter(r => {
    const matchesQuery = !query || (r.report_id || '').includes(query) || (r.code_hash || '').includes(query)
    const matchesRisk = (r.risk_score || 0) >= minRisk
    return matchesQuery && matchesRisk
  })

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h2 className="text-2xl font-bold text-white flex items-center gap-3">
            <Clock className="w-6 h-6 text-audit-accent" />
            历史审计记录
          </h2>
          <p className="text-audit-muted mt-1">共 {reports.length} 份报告 · 仅保留本地生成的报告</p>
        </div>
        <button
          onClick={load}
          className="flex items-center gap-2 px-4 py-2 rounded-lg bg-audit-border/50 text-audit-text hover:bg-audit-border transition"
        >
          <Loader2 className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          刷新
        </button>
      </div>

      {/* Filters */}
      <div className="bg-audit-panel rounded-2xl border border-audit-border p-4 flex flex-wrap gap-4 items-center">
        <div className="flex-1 min-w-[260px] relative">
          <Search className="w-4 h-4 text-audit-muted absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            value={query}
            onChange={e => setQuery(e.target.value)}
            placeholder="搜索报告ID或代码哈希..."
            className="w-full pl-9 pr-4 py-2 rounded-lg bg-[#0d1117] border border-audit-border text-audit-text text-sm focus:outline-none focus:ring-2 focus:ring-audit-accent/50"
          />
        </div>
        <div className="flex items-center gap-2">
          <Filter className="w-4 h-4 text-audit-muted" />
          <span className="text-sm text-audit-muted">最低风险:</span>
          <select
            value={minRisk}
            onChange={e => setMinRisk(Number(e.target.value))}
            className="px-3 py-2 rounded-lg bg-[#0d1117] border border-audit-border text-audit-text text-sm focus:outline-none focus:ring-2 focus:ring-audit-accent/50"
          >
            <option value={0}>全部</option>
            <option value={2}>≥ 中危 (2)</option>
            <option value={4}>≥ 高危 (4)</option>
            <option value={7}>≥ 严重 (7)</option>
          </select>
        </div>
      </div>

      {/* List */}
      <div className="bg-audit-panel rounded-2xl border border-audit-border overflow-hidden">
        {loading ? (
          <div className="py-24 text-center">
            <Loader2 className="w-10 h-10 animate-spin text-audit-accent mx-auto mb-3" />
            <div className="text-audit-muted">加载中...</div>
          </div>
        ) : error ? (
          <div className="py-16 text-center">
            <AlertTriangle className="w-10 h-10 text-red-500 mx-auto mb-3" />
            <div className="text-red-400 mb-2">加载失败: {error}</div>
            <button onClick={load} className="text-audit-accent text-sm hover:underline">重试</button>
          </div>
        ) : filtered.length === 0 ? (
          <div className="py-24 text-center">
            <FileBarChart className="w-12 h-12 text-audit-muted mx-auto mb-4" />
            <h3 className="text-xl font-bold text-white mb-2">暂无报告</h3>
            <p className="text-audit-muted mb-6">
              {reports.length > 0 ? '当前筛选条件下无匹配记录' : '还没有执行过任何代码审计任务'}
            </p>
            <Link
              to="/"
              className="inline-flex items-center gap-2 px-6 py-2.5 rounded-xl bg-gradient-to-r from-green-600 to-green-500 text-white font-medium shadow-lg shadow-green-600/20 hover:from-green-500 hover:to-green-400 transition"
            >
              去开始第一次审计 →
            </Link>
          </div>
        ) : (
          <div className="divide-y divide-audit-border">
            {filtered.map((r, i) => {
              const rc = riskColor(r.risk_score || 0)
              return (
                <Link
                  key={r.report_id || i}
                  to={`/report/${r.report_id}`}
                  className="flex items-center justify-between gap-4 p-5 hover:bg-audit-border/20 transition group"
                >
                  <div className="flex items-center gap-4 min-w-0 flex-1">
                    <div
                      className="w-12 h-12 rounded-xl flex items-center justify-center flex-shrink-0 border"
                      style={{ background: `${rc.bg}20`, borderColor: `${rc.bg}40` }}
                    >
                      <Shield className={`w-6 h-6 ${rc.text}`} />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-3 flex-wrap">
                        <span className="font-mono text-white font-semibold">#{r.report_id}</span>
                        <span className={`px-2 py-0.5 rounded text-xs font-bold text-white ${rc.bg}`}>
                          ⚡ {rc.label}
                        </span>
                      </div>
                      <div className="flex items-center gap-4 mt-1 text-xs text-audit-muted flex-wrap">
                        <span>{r.timestamp}</span>
                        <span>漏洞: {r.vuln_count || 0} 个</span>
                        <span className="font-mono">SHA: {r.code_hash}</span>
                      </div>
                    </div>
                  </div>
                  <ChevronRight className="w-5 h-5 text-audit-muted group-hover:text-audit-accent transition group-hover:translate-x-1" />
                </Link>
              )
            })}
          </div>
        )}
      </div>
    </div>
  )
}
