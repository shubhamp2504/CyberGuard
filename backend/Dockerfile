# Multi-stage hardened build for CyberGuard Backend (Java 17)
FROM eclipse-temurin:17.0.13_11-jdk-alpine AS build
WORKDIR /app

COPY pom.xml .
COPY src ./src
RUN apk add --no-cache maven && mvn -B -DskipTests package

FROM eclipse-temurin:17.0.13_11-jre-alpine
WORKDIR /app

RUN addgroup -S cyberguard && adduser -S -G cyberguard cyberguard

COPY --from=build /app/target/cyberguard-backend-*.jar /app/app.jar
RUN chown -R cyberguard:cyberguard /app

USER cyberguard
EXPOSE 8088

HEALTHCHECK --interval=15s --timeout=5s --start-period=25s --retries=5 \
  CMD wget -qO- http://127.0.0.1:8088/actuator/health | grep -q '"status":"UP"' || exit 1

ENTRYPOINT ["java", "-XX:+UseContainerSupport", "-XX:MaxRAMPercentage=75.0", "-jar", "/app/app.jar"]
