# Stage 1: Build Go Blind-Relay Server
FROM golang:1.23-alpine AS builder
WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /bharatchat-server .

# Stage 2: Minimal Runtime Image
FROM alpine:3.20
RUN apk add --no-cache ca-certificates
WORKDIR /app

COPY --from=builder /bharatchat-server /app/bharatchat-server
ENV PORT=8080
EXPOSE 8080

CMD ["/app/bharatchat-server"]
