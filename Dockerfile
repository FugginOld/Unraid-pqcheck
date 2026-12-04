# Build: docker build -t pqcheck .
# Run:   docker run --rm --network host pqcheck truenas.lan
#        docker run --rm --network host -v ./targets.txt:/targets.txt:ro pqcheck -f /targets.txt
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /pqcheck .

FROM scratch
COPY --from=build /pqcheck /pqcheck
USER 65534:65534
EXPOSE 8484
ENTRYPOINT ["/pqcheck"]
