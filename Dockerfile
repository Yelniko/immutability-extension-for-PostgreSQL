FROM postgres:19.0-trixie AS build

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       build-essential gcc-14 libcurl4-openssl-dev libssl-dev \
       "postgresql-server-dev-19=$PG_VERSION" \
    && test "$(dpkg-query -W -f='${Version}' postgresql-19)" = "$PG_VERSION" \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY Makefile immutability_extension.control ./
COPY src/ ./src/
COPY libs/ ./libs/
COPY sql/ ./sql/
RUN make PG_CONFIG=/usr/lib/postgresql/19/bin/pg_config CC=gcc-14 with_llvm=no clean \
    && make -j4 PG_CONFIG=/usr/lib/postgresql/19/bin/pg_config CC=gcc-14 with_llvm=no \
    && make PG_CONFIG=/usr/lib/postgresql/19/bin/pg_config CC=gcc-14 with_llvm=no \
       DESTDIR=/extension install

FROM postgres:19.0-trixie

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       libcurl4t64 libssl3t64 ca-certificates curl openssl \
    && curl --fail --show-error --location --retry 3 \
       https://freetsa.org/files/cacert.pem \
       --output /usr/local/share/ca-certificates/freetsa.crt \
    && openssl x509 -in /usr/local/share/ca-certificates/freetsa.crt -noout \
    && update-ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /extension/ /
