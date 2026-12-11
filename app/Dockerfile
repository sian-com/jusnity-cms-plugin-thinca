FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 改ざん検知の基準（正常な公開ページ）をイメージに焼き込む。root 所有のため、アプリのユーザーは書き換えられない。
COPY site/public /opt/lab/site_baseline

# アプリは root 以外（uid 10001）で動かす。取り込んだメディアは公開ページの外の /srv/site/uploads に置く。
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin labapp \
    && mkdir -p /srv/site/public /srv/site/uploads \
    && chown 10001:10001 /srv/site/uploads \
    && chmod 0750 /srv/site/uploads

COPY app/main.py .

USER 10001
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
