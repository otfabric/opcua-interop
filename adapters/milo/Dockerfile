# Where the base images come from: pinned by digest, so a mirror of Docker Hub
# serves the same images (see the Makefile). Build from the repository root.
ARG BASE_REGISTRY=docker.io/library
ARG MAVEN_VERSION=3.9.16
ARG MAVEN_DIGEST=sha256:93b8a14ea2f412782e4e842651273b4d903e35cc496284f178fbbe2d67d00976
ARG TEMURIN_JRE_DIGEST=sha256:1c6798886da1ae157e6c751cedb80eacf15d883e651ffe9acdcc534c19f482de
ARG MILO_VERSION=

# Stage 1: build — use the official maven image (Maven + JDK pre-installed)
FROM ${BASE_REGISTRY}/maven:${MAVEN_VERSION}-eclipse-temurin-25@${MAVEN_DIGEST} AS builder

ARG MILO_VERSION

WORKDIR /build

COPY adapters/milo/pom.xml .
RUN mvn -B dependency:go-offline -q ${MILO_VERSION:+-Dmilo.version=${MILO_VERSION}}

COPY adapters/milo/src/ src/
# FixtureLoaderTest reads the baseline fixture at ../fixtures from /build.
COPY fixtures/baseline/fixture.json /fixtures/baseline/fixture.json
# The JUnit tests of the adapter run here, as the other images run theirs.
RUN mvn -B package ${MILO_VERSION:+-Dmilo.version=${MILO_VERSION}} && \
    cp target/opcua-interop-milo-*.jar target/opcua-interop-milo.jar

# Stage 2: runtime
FROM ${BASE_REGISTRY}/eclipse-temurin:25-jre-jammy@${TEMURIN_JRE_DIGEST} AS runtime

RUN useradd --system --uid 10001 --create-home --home-dir /home/opcua \
         --shell /usr/sbin/nologin opcua \
    && mkdir -p /app /run/opcua-interop \
    && chown opcua:opcua /run/opcua-interop

COPY --from=builder /build/target/opcua-interop-milo.jar /app/opcua-interop-milo.jar

USER opcua
EXPOSE 4840

ENTRYPOINT ["java", "-jar", "/app/opcua-interop-milo.jar"]
