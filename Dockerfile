FROM golang:1.26 AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.Version=${VERSION}" -o /corsair .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /corsair /corsair
ENV CORSAIR_INTERFACE=0.0.0.0
EXPOSE 8080
ENTRYPOINT ["/corsair"]
