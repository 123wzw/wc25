import { Link, Outlet, useLocation } from 'react-router-dom'
import { Shield, Clock, Home as HomeIcon, Github } from 'lucide-react'

export default function Layout() {
  const location = useLocation()
  const links = [
    { to: '/', icon: HomeIcon, label: '审计工作台' },
    { to: '/history', icon: Clock, label: '历史记录' },
  ]

  return (
    <div className="min-h-screen flex flex-col">
      {/* Header */}
      <header className="bg-audit-panel/80 backdrop-blur-md border-b border-audit-border sticky top-0 z-40">
        <div className="max-w-[1400px] mx-auto px-6 h-16 flex items-center justify-between">
          <Link to="/" className="flex items-center gap-3 group">
            <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-[#58a6ff] to-[#bc8cff] flex items-center justify-center shadow-lg shadow-[#58a6ff]/20 group-hover:shadow-[#58a6ff]/40 transition-shadow">
              <Shield className="w-5 h-5 text-white" />
            </div>
            <div>
              <h1 className="text-lg font-bold gradient-text">CodeGuard</h1>
              <p className="text-xs text-audit-muted -mt-0.5">高端代码审计沙箱 · 双模型交叉审计</p>
            </div>
          </Link>

          <nav className="flex items-center gap-2">
            {links.map(l => {
              const active = location.pathname === l.to
              return (
                <Link
                  key={l.to}
                  to={l.to}
                  className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-all ${
                    active
                      ? 'bg-audit-accent/15 text-audit-accent ring-1 ring-audit-accent/30'
                      : 'text-audit-muted hover:text-audit-text hover:bg-audit-border/40'
                  }`}
                >
                  <l.icon className="w-4 h-4" />
                  {l.label}
                </Link>
              )
            })}
            <a
              href="https://github.com"
              target="_blank"
              rel="noreferrer"
              className="ml-2 p-2 rounded-lg text-audit-muted hover:text-audit-text hover:bg-audit-border/40 transition"
              title="GitHub"
            >
              <Github className="w-4 h-4" />
            </a>
          </nav>
        </div>
      </header>

      {/* Main */}
      <main className="flex-1 max-w-[1400px] w-full mx-auto px-6 py-6">
        <Outlet />
      </main>

      {/* Footer */}
      <footer className="border-t border-audit-border py-6 text-center text-xs text-audit-muted">
        <p>
          🔒 Docker 隔离沙箱 · 双大语言模型交叉审计 · 动态行为分析 · 可视化审计报告
        </p>
      </footer>
    </div>
  )
}
