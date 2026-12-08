# Profiled QUIC dependency update

This fork candidate combines upstream uTLS commit
`360383f893fbe954ff12a701b87295406abbc156` with the profiled QUIC early-data
behavior previously published at
`7effde6a93dc68c3535eaa590b6d28c503e18ff6`.
The upstream commit requires Go 1.27 and includes the Go 1.27.1 TLS sync,
QUIC cancellation and preset transport-parameter fixes, and multiple-key-share
handling. It is an upstream source revision, not a new upstream stable release.

The fork continues to pass application-controlled session events through the
standard QUIC event implementation, including error events. Upstream now supplies
the session-event configuration and session storage, so the duplicate fork
implementations are removed. Custom ClientHello construction retains early-data
state, and HelloRetryRequest removes early data before using upstream's PSK
binder update. Preset cloning and transport-parameter delivery follow upstream.

## Validation

Run locally on macOS arm64 with Go 1.27.4, GOWORK=off, GOMAXPROCS=3 and -p=2:

- Focused UQUIC and key-share tests passed, including ordinary resumption,
  HelloRetryRequest rejecting early data, and application-disabled early data.
- The complete `go test -race -count=1 ./...` suite passed.
- `GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 go build ./...` passed.
- `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./...` passed.
- `git diff --check` passed.

These are library and cross-compilation checks. They do not establish physical
RouterOS, mobile-device, WAN or application-release acceptance. Consumers must
pin the immutable published fork version explicitly; Go does not inherit a
dependency's replace directives.
