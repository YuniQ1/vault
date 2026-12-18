# linkee-vault-web（M4 原型）：Go 内嵌静态页 → distroless（无需 nginx/外部前端依赖）
FROM golang:1.25-alpine AS build
WORKDIR /src
ARG GOPROXY=https://goproxy.cn,direct
ENV GOPROXY=${GOPROXY}
COPY go.mod ./

COPY main.go auth.go ./
COPY static ./static
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/vault-web .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/vault-web /vault-web
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/vault-web"]
