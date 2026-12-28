# Build context: examples/agent-docker
#   docker build -f examples/agent-k8s/images/openai-mock.Dockerfile \
#     -t lightrail-langchain-openai-mock:latest examples/agent-docker
FROM python:3.12-slim

COPY openai-mock/server.py /server.py

CMD ["python", "-u", "/server.py"]
