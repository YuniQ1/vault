# linkee-vault-service（specs/028）：构建 golang:1.25-alpine → distroless static。
FROM golang:1.25-alpine AS build
WORKDIR /src
ARG GOPROXY=https://goproxy.cn,direct
ENV GOPROXY=${GOPROXY}
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/vault-service ./cmd/vault-service

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/vault-service /vault-service
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/vault-service"]
