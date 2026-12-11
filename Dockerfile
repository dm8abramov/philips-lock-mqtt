FROM python:3.13-slim
WORKDIR /app
COPY addon/requirements.txt .
RUN --mount=type=bind,source=.,target=/build-source \
    if [ -d /build-source/wheels ]; then \
      python -m pip install --no-cache-dir --require-hashes --no-index --find-links /build-source/wheels -r requirements.txt; \
    else \
      python -m pip install --no-cache-dir --only-binary=:all: --require-hashes --timeout 8 --retries 1 -r requirements.txt || \
        python -m pip install --no-cache-dir --only-binary=:all: --require-hashes --timeout 8 --retries 1 \
          --index-url https://pypi.tuna.tsinghua.edu.cn/simple -r requirements.txt; \
    fi
COPY addon/run.py addon/protected_report.py addon/paired_gateway.py addon/settings.py .
COPY custom_components/philips_easykey/addon_status.py custom_components/philips_easykey/const.py \
     custom_components/philips_easykey/control.py custom_components/philips_easykey/gateway.py \
     custom_components/philips_easykey/mqtt.py custom_components/philips_easykey/telemetry.py \
     custom_components/philips_easykey/configuration.py custom_components/philips_easykey/mqtt.crt philips_easykey/
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["python", "-u", "run.py"]
