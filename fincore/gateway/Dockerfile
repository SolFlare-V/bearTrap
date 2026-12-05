# Fincore gateway: unprivileged nginx. The same image runs the fincore-reloader sidecar (different entrypoint).
FROM nginxinc/nginx-unprivileged:1.27-alpine

USER root
RUN rm -f /etc/nginx/conf.d/default.conf
COPY nginx.conf /etc/nginx/nginx.conf
COPY reload_watcher.sh /usr/local/bin/fincore_reload_watcher.sh
# geo's include fails on an empty glob, so the live file must always exist.
RUN chmod 0555 /usr/local/bin/fincore_reload_watcher.sh \
 && mkdir -p /etc/nginx/fincore \
 && echo '# managed by the BearTrap fincore router' > /etc/nginx/fincore/fincore_hostile.conf \
 && chown -R 101:101 /etc/nginx/fincore
USER 101
