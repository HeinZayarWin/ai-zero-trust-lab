FROM python:3.12-alpine

RUN addgroup -S app && adduser -S -G app -u 10001 app
WORKDIR /app
COPY requirements.txt /app/
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY --chown=app:app app.py policy_engine.py authorization_grant.py workload_tls.py healthcheck.py bootstrap_test_accounts.py bootstrap_workload_pki.py bootstrap_policy_grant_key.py cli.py /app/
COPY --chown=app:app policies/ /app/policies/
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["python", "/app/app.py"]
