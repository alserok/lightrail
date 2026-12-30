# Build context: examples/agent-docker
#   docker build -f examples/agent-k8s/images/ollama.Dockerfile \
#     -t lightrail-langchain-ollama:latest examples/agent-docker
FROM python:3.12-slim

COPY ollama/server.py /server.py

CMD ["python", "-u", "/server.py"]
