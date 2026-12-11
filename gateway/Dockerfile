FROM nginx:1.27-alpine

# 公開ページは名前付きボリュームに置く。初回起動時に 10-seed-site.sh が /opt/site_seed から写す。
RUN rm -rf /usr/share/nginx/html/*
COPY gateway/nginx.conf /etc/nginx/conf.d/default.conf
COPY site/public /opt/site_seed
COPY gateway/10-seed-site.sh /docker-entrypoint.d/10-seed-site.sh
RUN chmod 0755 /docker-entrypoint.d/10-seed-site.sh
