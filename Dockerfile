FROM golang:1.21-alpine AS builder

WORKDIR /app

# 复制代码
COPY soda_decrypt_proxy.go .

# 编译
RUN go build -o soda-decrypt soda_decrypt_proxy.go

# 运行阶段
FROM alpine:latest

WORKDIR /app

# 复制编译好的二进制文件
COPY --from=builder /app/soda-decrypt .

# 暴露端口
EXPOSE 8080

# 运行
CMD ["./soda-decrypt"]
