# 安装 ollama (如果没有安装)
# 请参考 https://ollama.ai

# 下载两个模型 (请根据显存大小调整, 小显存可以用更小的模型)
ollama pull qwen2.5-coder:7b
ollama pull deepseek-coder-v2:16b

# 构建沙箱执行镜像
docker build -t audit-python-sandbox:latest ./sandbox-image

# 构建后端与前端镜像
docker compose build

# 启动服务
docker compose up -d

echo "服务已启动:"
echo "  前端界面: http://localhost:3000"
echo "  后端API:  http://localhost:8000"
echo "  API文档:  http://localhost:8000/docs"
