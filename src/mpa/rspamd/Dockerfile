# Debian's ICU, rebuilt with the fix for ICU-23165 (icu-23165.patch), a null
# pointer read in the ISO-2022-CN-CNS converter that trixie's libicu76 still
# has. Built from the current trixie source, so it keeps Debian's own fixes.
# Once Debian ships this fix, the patch no longer applies and the build fails:
# remove this stage then.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS icu

RUN sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources && \
    apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends dpkg-dev devscripts && \
    DEBIAN_FRONTEND=noninteractive apt-get build-dep -y --arch-only icu && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY icu-23165.patch /build/
RUN apt-get update && apt-get source icu && rm -rf /var/lib/apt/lists/* && \
    cd icu-*/ && \
    patch -p1 --forward < /build/icu-23165.patch && \
    DEBFULLNAME="ST Messages build" DEBEMAIL="build@localhost" \
        dch --local +stmsg --distribution trixie "Fix ICU-23165 (ISO-2022-CN-CNS null dereference)." && \
    DEB_BUILD_OPTIONS="nocheck nodoc" dpkg-buildpackage -B -uc -us && \
    mkdir /debs && cp ../libicu76_*.deb /debs/

# rspamd, built from a pinned commit with rspamd-fallback-charset.patch and
# rspamd-base64-padding.patch (base64 decoded up to its first "=", as the app decodes it). The
# directories are those of rspamd.com's packages (debian/rules), which also
# build with LuaJIT and Hyperscan (vectorscan on arm64).
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS rspamd

# Tag 4.3.3
ARG RSPAMD_COMMIT=2be07268048c6c28d9c7c1bf3a023b0d4955bd8e

RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates git cmake make gcc g++ pkgconf perl ragel \
        binutils-dev libarchive-dev libcurl4-openssl-dev libglib2.0-dev \
        libicu-dev libluajit-5.1-dev libmagic-dev libpcre2-dev libsodium-dev \
        libsqlite3-dev libssl-dev libunwind-dev libvectorscan-dev zlib1g-dev && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY rspamd-fallback-charset.patch rspamd-base64-padding.patch /build/
RUN git init -q . && \
    git fetch -q --depth 1 https://github.com/rspamd/rspamd.git "$RSPAMD_COMMIT" && \
    git checkout -q FETCH_HEAD && \
    test "$(git rev-parse HEAD)" = "$RSPAMD_COMMIT" && \
    git apply /build/rspamd-fallback-charset.patch && \
    git apply /build/rspamd-base64-padding.patch

RUN cmake -S . -B build \
        -DCMAKE_BUILD_TYPE=RelWithDebInfo \
        -DCMAKE_INSTALL_PREFIX:PATH=/usr \
        -DCONFDIR=/etc/rspamd \
        -DMANDIR=/usr/share/man \
        -DRUNDIR=/run/rspamd \
        -DDBDIR=/var/lib/rspamd \
        -DLOGDIR=/var/log/rspamd \
        -DSHAREDIR=/usr/share/rspamd \
        -DLIBDIR=/usr/lib/rspamd \
        -DINCLUDEDIR=/usr/include \
        -DCMAKE_BUILD_WITH_INSTALL_RPATH=ON \
        -DNO_TARGET_VERSIONS=1 \
        -DENABLE_PCRE2=ON \
        -DENABLE_LUAJIT=ON \
        -DENABLE_HYPERSCAN=ON && \
    cmake --build build -j"$(nproc)" && \
    DESTDIR=/out cmake --install build --strip

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

# Bump to force an apt refresh + security upgrade of the base OS.
ENV MIN_UPDATE_DATE="2026-12-07"

RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get upgrade -y && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ruby nginx netcat-openbsd procps ca-certificates adduser \
        libarchive13t64 libbinutils libglib2.0-0t64 libicu76 libluajit-5.1-2 \
        libpcre2-8-0 libsodium23 libsqlite3-0 libssl3t64 libvectorscan5 zlib1g && \
    rm -rf /var/lib/apt/lists/*

COPY --from=rspamd /out/ /
RUN adduser --system --group --home /var/lib/rspamd --no-create-home _rspamd && \
    ! ldd /usr/bin/rspamd /usr/bin/rspamadm /usr/lib/rspamd/*.so | grep 'not found'

# Over Debian's libicu76, which rspamd links to (see the icu stage). Only over
# the version it was built from: a cached icu stage must not downgrade a newer
# Debian release (rebuild it with --no-cache).
COPY --from=icu /debs/ /tmp/debs/
RUN installed="$(dpkg-query -W -f='${Version}' libicu76)" && \
    built="$(dpkg-deb -f /tmp/debs/libicu76_*.deb Version)" && \
    test "$built" = "$installed+stmsg1" && \
    dpkg -i /tmp/debs/libicu76_*.deb && rm -rf /tmp/debs

RUN mkdir -p /var/lib/rspamd && \
    mkdir -p /var/run/rspamd && \
    chown -R _rspamd:_rspamd /var/lib/rspamd /var/run/rspamd

# Set up nginx directories
RUN mkdir -p /usr/share/nginx/logs/ && \
    ln -sf /dev/stdout /usr/share/nginx/logs/access.log && \
    ln -sf /dev/stderr /usr/share/nginx/logs/error.log

# Copy configuration files
COPY rspamd.conf /app/rspamd.conf
COPY base_nginx.conf /etc/nginx/nginx.conf
COPY servers.conf.erb /etc/nginx/servers.conf.erb
COPY start.sh /start.sh

RUN chmod +x /start.sh

ENV PORT=8010

CMD ["/start.sh"]