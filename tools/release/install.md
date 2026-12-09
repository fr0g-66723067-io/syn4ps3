```sh
# released binary (linux/amd64 shown; all five targets are on the release)
curl -LO https://github.com/fr0g-66723067-io/syn4ps3/releases/download/v@VERSION@/syn4ps3_v@VERSION@_linux_amd64
curl -LO https://github.com/fr0g-66723067-io/syn4ps3/releases/download/v@VERSION@/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
chmod +x syn4ps3_v@VERSION@_linux_amd64

# from source: Go 1.27.3 (committed CO-RE eBPF objects; no Clang required)
go build -o syn4ps3 ./cmd/syn4ps3
```
