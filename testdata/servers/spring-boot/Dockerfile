FROM maven:3.10.0-eclipse-temurin-27-resolute@sha256:a83dca2f65c72ace081f55a63231adbd6d88741caa4fdc68f7d5c9e450d1070c AS build
WORKDIR /app
COPY pom.xml .
COPY src src
RUN --mount=type=cache,target=/root/.m2 mvn --batch-mode --no-transfer-progress package

FROM build AS coverage
ARG JACOCO_VERSION=0.8.16
RUN --mount=type=cache,target=/root/.m2 \
    mvn --batch-mode --no-transfer-progress dependency:copy \
        "-Dartifact=org.jacoco:org.jacoco.agent:${JACOCO_VERSION}:jar:runtime" -DoutputDirectory=/app && \
    mvn --batch-mode --no-transfer-progress dependency:copy \
        "-Dartifact=org.jacoco:org.jacoco.cli:${JACOCO_VERSION}:jar:nodeps" -DoutputDirectory=/app && \
    mv org.jacoco.agent-*-runtime.jar agent.jar && mv org.jacoco.cli-*-nodeps.jar cli.jar
USER 65532:65532
ENTRYPOINT ["java", "-javaagent:agent.jar=destfile=/tmp/coverage.dat,includes=example.*", "-jar", "target/origin.jar"]

FROM eclipse-temurin:27-jre@sha256:e75a6c838b4ae25e225bd1c3d9cec1e705a2f451ab766b14315b93882623267d
COPY --from=build /app/target/origin.jar /app.jar
USER 65532:65532
ENTRYPOINT ["java", "-jar", "/app.jar"]
