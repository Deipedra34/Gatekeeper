# syntax=docker/dockerfile:1

# The example gRPC echo backend (examples/grpc-echo) for
# docker-compose.yml. It's part of the gatekeeper Go module, so it builds
# from the repository root:
#
#   docker build -f examples/grpc-echo/Dockerfile .

FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY examples/grpc-echo ./examples/grpc-echo

ARG TARGETOS
ARG TARGETARCH

RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" \
    -o /out/grpc-echo ./examples/grpc-echo

FROM alpine:3.20

RUN addgroup -S grpcecho && adduser -S grpcecho -G grpcecho

WORKDIR /app
COPY --from=builder /out/grpc-echo ./grpc-echo

USER grpcecho

EXPOSE 50051

ENTRYPOINT ["./grpc-echo", "-addr", ":50051"]
