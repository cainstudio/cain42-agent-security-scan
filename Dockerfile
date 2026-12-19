FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY attacks ./attacks
RUN pip install --no-cache-dir .
ENTRYPOINT ["cain-scan"]
CMD ["--help"]
