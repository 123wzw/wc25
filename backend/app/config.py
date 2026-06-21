from pydantic_settings import BaseSettings
from typing import Optional, Dict


SUPPORTED_LANGUAGES = {
    "python": {
        "name": "Python",
        "image": "audit-python-sandbox:latest",
        "file_ext": "py",
        "description": "Python 3.11",
    },
    "cpp": {
        "name": "C++",
        "image": "audit-cpp-sandbox:latest",
        "file_ext": "cpp",
        "description": "GCC 12 with C++17",
    },
    "java": {
        "name": "Java",
        "image": "audit-java-sandbox:latest",
        "file_ext": "java",
        "description": "OpenJDK 17",
    },
    "go": {
        "name": "Go",
        "image": "audit-go-sandbox:latest",
        "file_ext": "go",
        "description": "Go 1.22",
    },
}


class Settings(BaseSettings):
    ENV: str = "development"
    
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    LLM_MODEL_A: str = "qwen2.5-coder:7b"
    LLM_MODEL_B: str = "deepseek-coder-v2:16b"
    LLM_TIMEOUT: int = 300
    
    DOCKER_SOCKET: str = "unix://var/run/docker.sock"
    SANDBOX_NETWORK: str = "audit-sandbox-net"
    SANDBOX_MEM_LIMIT: str = "512m"
    SANDBOX_CPU_LIMIT: float = 1.0
    SANDBOX_TIMEOUT: int = 30
    SANDBOX_PIDS_LIMIT: int = 256
    
    SHARED_CODE_DIR: str = "/sandbox-shared/code"
    REPORT_OUTPUT_DIR: str = "/sandbox-shared/reports"
    
    MAX_CODE_SIZE: int = 65536
    
    class Config:
        env_file = ".env"


settings = Settings()
