FROM openeuler/openeuler:24.03-lts@sha256:ace677f48c79ae6bc17046cb8c2940b38f7050afc752c8463e1553b9e7b60974
ARG TARGETARCH
RUN --mount=type=cache,id=oe2403-${TARGETARCH},target=/var/cache/dnf,sharing=locked \
    sed -i '/^metalink=/d; s|^gpgkey=.*|gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-openEuler|' /etc/yum.repos.d/*.repo && \
    dnf install -y --disablerepo='*' --enablerepo=OS,update,everything \
        --setopt=install_weak_deps=False --setopt=max_parallel_downloads=8 'redis-7.*' && \
    redis-server --version | grep -q 'v=7\.' && redis-cli --version && \
    install -d -m 0700 -o redis -g redis /data
WORKDIR /data
COPY --chmod=755 redis-entrypoint.sh /usr/local/bin/redis-entrypoint
USER redis
EXPOSE 6379
ENTRYPOINT ["/usr/local/bin/redis-entrypoint"]
CMD ["redis-server", "--appendonly", "yes"]
