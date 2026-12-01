FROM python:3.15-slim
WORKDIR /duppel
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir .
COPY corpus ./corpus
COPY scenarios ./scenarios
COPY targets ./targets
COPY mocks ./mocks
ENV DUPPEL_ROOT=/duppel
ENTRYPOINT ["duppel"]
CMD ["--help"]
