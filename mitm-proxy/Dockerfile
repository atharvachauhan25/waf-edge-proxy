FROM golang:1.22
WORKDIR /app

# Download Go modules
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build the proxy
RUN go build -o mitmproxy ./cmd/proxy

# Expose proxy port
EXPOSE 8888

# Run the proxy
CMD ["./mitmproxy"]
