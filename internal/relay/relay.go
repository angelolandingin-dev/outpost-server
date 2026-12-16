// Package relay implements Outpost Server's file-transfer routing relay:
// plain SOCKS5 on RelayListen (default 127.0.0.1:15135) and the TLS variant
// on RelayTLSListen (default 127.0.0.1:15122). Pairs a sender CONNECT(DST=hash)
// with a receiver CONNECT(DST=hash||meta...) and splices the byte streams.
//
// Phase 5C scaffold: replaced with the full implementation.
package relay

// Service is a running relay handle.
type Service struct{}

// Close stops the relay listeners and active pairs.
func (s *Service) Close() {}
