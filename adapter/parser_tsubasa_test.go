package adapter

import (
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func TestParseTsubasaProxy(t *testing.T) {
	node := map[string]any{
		"name": "tsubasa-test", "type": "tsubasa",
		"server": "127.0.0.1", "port": 30000, "password": "example",
		"port-range": "30000-30007", "port-hop": 30, "udp": true,
	}
	proxy, err := ParseProxy(node)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	if proxy.Type() != C.Tsubasa || !proxy.SupportUDP() {
		t.Fatalf("unexpected type or UDP capability: %v %v", proxy.Type(), proxy.SupportUDP())
	}
	delete(node, "password")
	if _, err := ParseProxy(node); err == nil {
		t.Fatal("expected a missing password error")
	}
}
