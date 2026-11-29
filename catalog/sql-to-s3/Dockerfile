# sql-to-s3 needs a Postgres driver and an S3 client, which python:3.15-slim does not have.
# Until this image is published, template.yaml installs both at run time instead, so keep
# the two pip pins here the same as the ones there.
# Tag as well as digest: with a bare digest, Renovate's dockerfile manager tracks latest.
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

LABEL org.opencontainers.image.source="https://github.com/dagweave/catalog"
LABEL org.opencontainers.image.description="Postgres driver and S3 client for the sql-to-s3 catalog item"

RUN pip install --no-cache-dir --root-user-action=ignore \
      psycopg2-binary==2.9.13 \
      boto3==1.43.68
