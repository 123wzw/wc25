# ========================================================
# CodeGuard 高端代码审计沙箱 - Windows 启动脚本
# ========================================================

Write-Host ""
Write-Host "  _____          _      _____                     _ " -ForegroundColor Cyan
Write-Host " / ____|        | |    / ____|                   | |" -ForegroundColor Cyan
Write-Host "| |     ___   __| |   | |  __ _   _  __ _ _ __ __| |" -ForegroundColor Cyan
Write-Host "| |    / _ \ / _`` |   | | |_ | | | |/ _`` | '__/ _`` |" -ForegroundColor Cyan
Write-Host "| |___| (_) | (_| |   | |__| | |_| | (_| | | | (_| |" -ForegroundColor Cyan
Write-Host " \_____\___/ \__,_|    \_____|\__,_|\__,_|_|  \__,_|" -ForegroundColor Cyan
Write-Host ""
Write-Host "   高端代码审计沙箱 v1.0 - Docker + 双LLM交叉审计" -ForegroundColor Gray
Write-Host ""

# 检查 Docker
Write-Host "[1/6] 检查 Docker Desktop..." -ForegroundColor Yellow
try {
    $null = docker --version
    Write-Host "      Docker OK: $(docker --version)" -ForegroundColor Green
} catch {
    Write-Error "      未检测到 Docker。请先安装 Docker Desktop: https://www.docker.com/products/docker-desktop/"
    exit 1
}

# 检查 Ollama (可选提示)
Write-Host "[2/6] 检查本地 Ollama 服务..." -ForegroundColor Yellow
try {
    $ollamaResp = Invoke-RestMethod -Uri "http://localhost:11434/api/tags" -Method Get -TimeoutSec 3 -ErrorAction Stop
    Write-Host "      Ollama 服务运行中" -ForegroundColor Green
    $modelNames = $ollamaResp.models | ForEach-Object { $_.name }
    Write-Host "      已安装模型: $($modelNames -join ', ')" -ForegroundColor Gray
} catch {
    Write-Warning "      未检测到本地 Ollama 服务 (http://localhost:11434)"
    Write-Host "      请安装 Ollama: https://ollama.ai"
    Write-Host "      安装后执行: ollama pull qwen2.5-coder:7b ; ollama pull deepseek-coder-v2:16b"
    Write-Host "      若未启动 Ollama，后端会降级返回 '模型调用失败'，但沙箱仍可正常工作"
}

# 构建沙箱镜像
Write-Host "[3/6] 构建 Python 安全沙箱镜像..." -ForegroundColor Yellow
docker build -t audit-python-sandbox:latest ./sandbox-image
if ($LASTEXITCODE -ne 0) {
    Write-Error "      沙箱镜像构建失败"
    exit 1
}
Write-Host "      沙箱镜像构建完成" -ForegroundColor Green

# 构建前后端镜像
Write-Host "[4/6] 构建后端 + 前端镜像 (首次较慢)..." -ForegroundColor Yellow
docker compose build
if ($LASTEXITCODE -ne 0) {
    Write-Error "      镜像构建失败"
    exit 1
}
Write-Host "      镜像构建完成" -ForegroundColor Green

# 启动
Write-Host "[5/6] 启动服务..." -ForegroundColor Yellow
docker compose up -d
if ($LASTEXITCODE -ne 0) {
    Write-Error "      服务启动失败"
    exit 1
}

Write-Host ""
Write-Host "[6/6] 🎉 启动完成！" -ForegroundColor Green
Write-Host "========================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "  🌐 前端界面:   http://localhost:3000" -ForegroundColor White
Write-Host "  🔌 后端API:    http://localhost:8000" -ForegroundColor White
Write-Host "  📖 API文档:    http://localhost:8000/docs" -ForegroundColor White
Write-Host "  🧠 健康检查:   http://localhost:8000/health" -ForegroundColor White
Write-Host ""
Write-Host "  查看日志:     docker compose logs -f" -ForegroundColor Gray
Write-Host "  停止服务:     docker compose down" -ForegroundColor Gray
Write-Host "  重启后端:     docker compose restart backend" -ForegroundColor Gray
Write-Host ""
Write-Host "  💡 提示: 首次审计会稍慢（容器冷启动 + LLM推理）" -ForegroundColor Yellow
Write-Host ""

Start-Sleep -Seconds 2
$launch = Read-Host "是否在浏览器打开前端界面? (Y/n)"
if ($launch -ne 'n' -and $launch -ne 'N') {
    Start-Process "http://localhost:3000"
}
