//go:build linux

package redirect

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/google/nftables/expr"
)

// These tests pin the wire-level encodings that netfilter expects: match
// expressions are byte-ordered per field type, and a wrong order makes the
// kernel silently fail to match packets rather than reject the rule.

func TestDestinationPortEncoding(t *testing.T) {
	exps := destinationPort(15001)
	if len(exps) != 2 {
		t.Fatalf("destinationPort() produced %d expressions, want 2", len(exps))
	}
	payload, ok := exps[0].(*expr.Payload)
	if !ok {
		t.Fatalf("first expression is %T, want *expr.Payload", exps[0])
	}
	if payload.Base != expr.PayloadBaseTransportHeader || payload.Offset != 2 || payload.Len != 2 || payload.DestRegister != 1 {
		t.Fatalf("payload = %+v, want transport header offset 2 len 2 into register 1", payload)
	}
	cmp, ok := exps[1].(*expr.Cmp)
	if !ok {
		t.Fatalf("second expression is %T, want *expr.Cmp", exps[1])
	}
	if want := []byte{0x3a, 0x99}; !bytes.Equal(cmp.Data, want) {
		t.Fatalf("port cmp data = %x, want big-endian %x", cmp.Data, want)
	}
}

func TestOwnerUIDUsesNativeByteOrder(t *testing.T) {
	exps := ownerUID(DefaultUID)
	meta, ok := exps[0].(*expr.Meta)
	if !ok || meta.Key != expr.MetaKeySKUID {
		t.Fatalf("first expression = %#v, want meta skuid", exps[0])
	}
	cmp, ok := exps[1].(*expr.Cmp)
	if !ok {
		t.Fatalf("second expression is %T, want *expr.Cmp", exps[1])
	}
	want := make([]byte, 4)
	binary.NativeEndian.PutUint32(want, DefaultUID)
	if !bytes.Equal(cmp.Data, want) {
		t.Fatalf("uid cmp data = %x, want native-endian %x", cmp.Data, want)
	}
}

func TestOutputInterfaceIsFixedLength(t *testing.T) {
	exps := outputInterface("lo")
	cmp, ok := exps[1].(*expr.Cmp)
	if !ok {
		t.Fatalf("second expression is %T, want *expr.Cmp", exps[1])
	}
	if len(cmp.Data) != 16 || cmp.Data[0] != 'l' || cmp.Data[1] != 'o' || cmp.Data[2] != 0 {
		t.Fatalf("interface cmp data = %v, want NUL-padded 16-byte \"lo\"", cmp.Data)
	}
}

func TestL4ProtoIsSingleByte(t *testing.T) {
	exps := l4Proto(6)
	cmp, ok := exps[1].(*expr.Cmp)
	if !ok {
		t.Fatalf("second expression is %T, want *expr.Cmp", exps[1])
	}
	if !bytes.Equal(cmp.Data, []byte{6}) {
		t.Fatalf("l4proto cmp data = %v, want [6]", cmp.Data)
	}
}

func TestRuleExpsFlattensGroups(t *testing.T) {
	got := ruleExps(
		ownerUID(DefaultUID),
		outputInterface("lo"),
		&expr.Verdict{Kind: expr.VerdictReturn},
	)
	if len(got) != 5 {
		t.Fatalf("ruleExps() produced %d expressions, want 5", len(got))
	}
	if _, ok := got[4].(*expr.Verdict); !ok {
		t.Fatalf("last expression is %T, want *expr.Verdict", got[4])
	}
}
