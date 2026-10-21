// Copyright 2026 The uTLS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"context"
	"testing"
	"time"
)

type sessionEventQUIC interface {
	Start(context.Context) error
	NextEvent() QUICEvent
	HandleData(QUICEncryptionLevel, []byte) error
	StoreSession(*SessionState) error
	ConnectionState() ConnectionState
}

func TestUQUICSessionEventsAndEarlyData(t *testing.T) {
	for _, retry := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "hello_retry"}[retry], func(t *testing.T) {
			clientConfig := testConfig.Clone()
			clientConfig.MinVersion = VersionTLS13
			clientConfig.MaxVersion = VersionTLS13
			clientConfig.NextProtos = []string{"h3"}
			clientConfig.ServerName = "example.go.dev"
			clientConfig.OmitEmptyPsk = true
			clientConfig.ClientSessionCache = NewLRUClientSessionCache(1)
			serverConfig := testConfig.Clone()
			serverConfig.MinVersion = VersionTLS13
			serverConfig.NextProtos = []string{"h3"}
			serverConfig.CurvePreferences = []CurveID{X25519}
			for attempt := range 3 {
				if retry && attempt == 1 {
					serverConfig.CurvePreferences = []CurveID{CurveP256}
				}
				u := UQUICClient(&QUICConfig{TLSConfig: clientConfig, EnableSessionEvents: true}, HelloCustom)
				if e := u.ApplyPreset(&ClientHelloSpec{TLSVersMin: VersionTLS13, TLSVersMax: VersionTLS13, CipherSuites: []uint16{TLS_AES_128_GCM_SHA256}, CompressionMethods: []uint8{0}, Extensions: []TLSExtension{
					&SNIExtension{ServerName: clientConfig.ServerName}, &SupportedCurvesExtension{Curves: []CurveID{X25519, CurveP256}}, &KeyShareExtension{KeyShares: []KeyShare{{Group: X25519}}}, &SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []SignatureScheme{PSSWithSHA256, ECDSAWithP256AndSHA256}}, &SupportedVersionsExtension{Versions: []uint16{VersionTLS13}}, &PSKKeyExchangeModesExtension{Modes: []uint8{1}}, &ALPNExtension{AlpnProtocols: []string{"h3"}}, &QUICTransportParametersExtension{}, &UtlsPreSharedKeyExtension{},
				}}); e != nil {
					t.Fatal(e)
				}
				server := QUICServer(&QUICConfig{TLSConfig: serverConfig, EnableSessionEvents: true})
				u.SetTransportParameters([]byte{1})
				server.SetTransportParameters([]byte{2})
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				if e := u.Start(ctx); e != nil {
					t.Fatal(e)
				}
				if e := server.Start(ctx); e != nil {
					t.Fatal(e)
				}
				ends := []sessionEventQUIC{u, server}
				complete := [2]bool{}
				stored, resumed, early, rejected := false, false, false, false
				idle, i := 0, 0
				for idle < 2 {
					q := ends[i]
					event := q.NextEvent()
					if event.Kind == QUICNoEvent {
						idle++
						i ^= 1
						continue
					}
					idle = 0
					switch event.Kind {
					case QUICWriteData:
						if e := ends[i^1].HandleData(event.Level, event.Data); e != nil {
							t.Fatal(e)
						}
					case QUICSetWriteSecret:
						if i == 0 && event.Level == QUICEncryptionLevelEarly {
							early = true
						}
					case QUICResumeSession:
						if i == 0 {
							resumed = true
							if attempt == 2 {
								event.SessionState.EarlyData = false
							}
						}
					case QUICStoreSession:
						if i != 0 {
							t.Fatal("server store event")
						}
						stored = true
						if e := u.StoreSession(event.SessionState); e != nil {
							t.Fatal(e)
						}
					case QUICRejectedEarlyData:
						rejected = true
					case QUICHandshakeDone:
						complete[i] = true
						if i == 1 {
							if e := server.SendSessionTicket(QUICSessionTicketOptions{EarlyData: true}); e != nil {
								t.Fatal(e)
							}
						}
					}
				}
				if !complete[0] || !complete[1] || !stored {
					t.Logf("handshake errors client=%v server=%v", u.conn.handshakeErr, server.conn.handshakeErr)
					t.Fatalf("UQUIC session event loop incomplete attempt=%d complete=%v stored=%v resumed=%v early=%v rejected=%v", attempt, complete, stored, resumed, early, rejected)
				}
				if attempt == 0 && (resumed || early) {
					t.Fatal("first connection resumed")
				}
				if attempt > 0 && (!resumed || !u.ConnectionState().DidResume) {
					t.Fatal("PSK resumption was not used")
				}
				if attempt == 1 && !early {
					t.Fatal("early write secret missing")
				}
				if retry && attempt == 1 && !rejected {
					t.Fatal("HRR did not reject early data")
				}
				if attempt == 2 && early {
					t.Fatal("changing the resume event failed to disable early data")
				}
				u.Close()
				server.Close()
				cancel()
			}
		})
	}
}
