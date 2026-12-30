FROM openeuler/openeuler:24.03-lts@sha256:ace677f48c79ae6bc17046cb8c2940b38f7050afc752c8463e1553b9e7b60974 AS compiler
ARG TARGETARCH
RUN --mount=type=cache,id=oe2403-${TARGETARCH},target=/var/cache/dnf,sharing=locked \
    sed -i '/^metalink=/d; s|^gpgkey=.*|gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-openEuler|' /etc/yum.repos.d/*.repo && \
    dnf install -y --disablerepo='*' --enablerepo=OS,update,everything \
        --setopt=install_weak_deps=False --setopt=max_parallel_downloads=8 gcc make tar bzip2 curl zlib-devel openssl-devel libicu-devel readline-devel
WORKDIR /src
# 固定源包与校验值。不同 CPU 的交付物不使用 -march=native。
RUN curl --fail --location --retry 4 -o pg.tar.bz2 https://ftp.postgresql.org/pub/source/v16.16/postgresql-16.16.tar.bz2 && \
    echo '9d5cd8633043b75740d5d59749c6b7365e6aeb53c47098b1a5e80bb18f87881a  pg.tar.bz2' | sha256sum -c - && \
    tar -xjf pg.tar.bz2 && cd postgresql-16.16 && \
    ./configure --prefix=/opt/pgsql --with-ssl=openssl --with-icu && \
    make -s -j4 && make -s install
ENV PATH="/opt/pgsql/bin:$PATH"
RUN curl --fail --location --retry 4 -o vector.tar.gz https://codeload.github.com/pgvector/pgvector/tar.gz/refs/tags/v0.8.7 && \
    echo 'cac0b10c360f05b2d521200105ba3697e773d4cd3731f5a915a7e37ebe0bea85  vector.tar.gz' | sha256sum -c - && \
    tar -xzf vector.tar.gz && cd pgvector-0.8.7 && \
    make -s -j4 OPTFLAGS="" && make -s install OPTFLAGS=""

FROM openeuler/openeuler:24.03-lts@sha256:ace677f48c79ae6bc17046cb8c2940b38f7050afc752c8463e1553b9e7b60974
ARG TARGETARCH
RUN --mount=type=cache,id=oe2403-${TARGETARCH},target=/var/cache/dnf,sharing=locked \
    sed -i '/^metalink=/d; s|^gpgkey=.*|gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-openEuler|' /etc/yum.repos.d/*.repo && \
    dnf install -y --disablerepo='*' --enablerepo=OS,update,everything \
        --setopt=install_weak_deps=False --setopt=max_parallel_downloads=8 libicu zlib openssl-libs readline shadow && \
    groupadd -g 10002 postgres && useradd -u 10002 -M -g postgres postgres && \
    install -d -m 0700 -o postgres -g postgres /var/lib/postgresql/data
COPY --from=compiler /opt/pgsql /opt/pgsql
COPY --chmod=755 postgres-entrypoint.sh /usr/local/bin/postgres-entrypoint
ENV PATH="/opt/pgsql/bin:$PATH" LANG=C.UTF-8 PGDATA=/var/lib/postgresql/data/cluster
USER postgres
RUN postgres --version && psql --version && test -s "$(pg_config --pkglibdir)/vector.so"
EXPOSE 5432
STOPSIGNAL SIGINT
ENTRYPOINT ["/usr/local/bin/postgres-entrypoint"]
CMD ["postgres"]
