// Copyright 2026 The uTLS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"bytes"
	"context"
	"errors"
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

type failingHRRPSK struct{ UtlsPreSharedKeyExtension }

func (*failingHRRPSK) UpdateOnHRR([]byte, *clientHandshakeStateTLS13, time.Time) error {
	return errors.New("test: cannot update the PSK for HRR")
}

func TestUQUICSessionEventsAndEarlyData(t *testing.T) {
	for _, name := range []string{"ordinary", "hello_retry", "failed_psk_update"} {
		t.Run(name, func(t *testing.T) {
			retry := name != "ordinary"
			clientConfig := testConfigClient.Clone()
			now := clientConfig.time()
			clientConfig.Time = func() time.Time { return now }
			clientConfig.MinVersion = VersionTLS13
			clientConfig.MaxVersion = VersionTLS13
			clientConfig.NextProtos = []string{"h3"}
			clientConfig.OmitEmptyPsk = true
			clientConfig.ClientSessionCache = NewLRUClientSessionCache(1)
			serverConfig := testConfigServer.Clone()
			serverConfig.MinVersion = VersionTLS13
			serverConfig.NextProtos = []string{"h3"}
			serverConfig.CurvePreferences = []CurveID{X25519}
			for attempt := range 3 {
				if retry && attempt == 1 {
					serverConfig.CurvePreferences = []CurveID{CurveP256}
				}
				u := UQUICClient(&QUICConfig{TLSConfig: clientConfig, EnableSessionEvents: true}, HelloCustom)
				failUpdate := name == "failed_psk_update" && attempt == 1
				if failUpdate {
					if err := u.conn.SetPskExtension(&failingHRRPSK{}); err != nil {
						t.Fatal(err)
					}
				}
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
				var hellos []clientHelloMsg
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
					case QUICErrorEvent:
						t.Fatal(event.Err)
					case QUICWriteData:
						if i == 0 && retry && attempt == 1 && event.Level == QUICEncryptionLevelInitial {
							var hello clientHelloMsg
							if !hello.unmarshal(bytes.Clone(event.Data)) {
								t.Fatal("invalid ClientHello")
							}
							hellos = append(hellos, hello)
							if len(hellos) == 1 {
								now = now.Add(200 * time.Millisecond)
							}
						}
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
				wantResume := attempt > 0 && !failUpdate
				if resumed != (attempt > 0) || u.ConnectionState().DidResume != wantResume {
					t.Fatalf("attempt=%d offered=%v resumed=%v failed update=%v", attempt, resumed, u.ConnectionState().DidResume, failUpdate)
				}
				if attempt == 1 && !early {
					t.Fatal("early write secret missing")
				}
				if retry && attempt == 1 {
					if !rejected || len(hellos) != 2 || len(hellos[0].pskIdentities) != 1 || hellos[1].earlyData {
						t.Fatal("expected HRR to reject early data and produce a second ClientHello")
					}
					public := u.conn.HandshakeState.Hello
					if failUpdate {
						if len(hellos[1].pskIdentities) != 0 || len(hellos[1].pskBinders) != 0 || len(public.PskIdentities) != 0 || len(public.PskBinders) != 0 {
							t.Fatal("stale PSK after failed update")
						}
					} else {
						if len(hellos[1].pskIdentities) != 1 || len(public.PskIdentities) != 1 {
							t.Fatal("missing resumed PSK after HRR")
						}
						age := hellos[1].pskIdentities[0].obfuscatedTicketAge
						if age != public.PskIdentities[0].ObfuscatedTicketAge || age-hellos[0].pskIdentities[0].obfuscatedTicketAge != 200 {
							t.Fatal("unexpected ticket age after HRR")
						}
					}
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
