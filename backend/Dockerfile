FROM python:3.11-slim

WORKDIR /app

COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir -r ./backend/requirements.txt

COPY backend/app ./backend/app
COPY backend/tests ./backend/tests
COPY backend/pyproject.toml ./backend/pyproject.toml
COPY sandboxes ./sandboxes
COPY mcp_servers ./mcp_servers
COPY skills ./skills
COPY policies ./policies
COPY frontend ./frontend

WORKDIR /app/backend
ENV PYTHONPATH=/app:/app/backend

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
