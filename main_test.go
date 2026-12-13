package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"testing"
)

func TestEndpoints(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "::1", "2001:db8::abcd"} {
		ip := net.ParseIP(addr)
		v6 := ip.To4() == nil
		if !v6 {
			ip = ip.To4()
		}
		raw := append([]byte(nil), ip...)
		for i := 0; i < len(raw); i += 4 {
			binary.BigEndian.PutUint32(raw[i:i+4], binary.NativeEndian.Uint32(raw[i:i+4]))
		}
		got, port, err := parseHexIPPort(fmt.Sprintf("%s:01BB", hex.EncodeToString(raw)), v6)
		if err != nil || got != addr || port != 443 {
			t.Fatalf("%s %d %v", got, port, err)
		}
	}
}
func TestIPv6Filter(t *testing.T) {
	s := []Socket{{LocalIP: "2001:db8::1"}, {LocalIP: "2001:db8::2"}}
	got, err := filterSockets(s, "", "2001:db8::1", "", "", 0)
	if err != nil || len(got) != 1 {
		t.Fatal(got, err)
	}
}
func TestInvalidEndpoint(t *testing.T) {
	if _, _, err := parseHexIPPort("0100007F:10000", false); err == nil {
		t.Fatal("accepted invalid port")
	}
}
