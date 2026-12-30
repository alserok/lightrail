//go:build linux

package init

import (
	"encoding/binary"
	"fmt"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

const (
	redirectChain = "redirect"
	rejectChain   = "reject-quic"
)

// MustInstall programs the redirect rules into the current network namespace,
// replacing any previously installed Lightrail table so the operation is
// idempotent. It requires root (CAP_NET_ADMIN) and a Linux kernel with
// nftables support. The rules cover IPv4 and IPv6 together through the inet
// family:
//
//   - output TCP owned by ExemptUID, loopback, and port 53 bypass the
//     redirect; all other output TCP is redirected to cfg.Port.
//   - output non-DNS UDP is rejected with ICMP port-unreachable so QUIC/HTTP3
//     clients fall back to TCP. Loopback is exempt because container DNS
//     resolvers rewrite resolver queries to loopback ports.
//
// MustInstall is the startup variant of Install.
func MustInstall(cfg Config) {
	if err := Install(cfg); err != nil {
		panic(err)
	}
}

func Install(cfg Config) error {
	if err := cfg.validate(); err != nil {
		return err
	}

	conn, err := nftables.New(nftables.AsLasting())
	if err != nil {
		return fmt.Errorf("open nftables netlink connection: %w", err)
	}
	defer conn.CloseLasting()

	// Replace a previous table of the same name (for example when an install
	// is re-run in the same namespace).
	tables, err := conn.ListTables()
	if err != nil {
		return fmt.Errorf("list nftables tables: %w", err)
	}
	replaced := false
	for _, table := range tables {
		if table.Name == TableName && table.Family == nftables.TableFamilyINet {
			conn.DelTable(table)
			replaced = true
		}
	}
	if replaced {
		if err := conn.Flush(); err != nil {
			return fmt.Errorf("remove previous %q nftables table: %w", TableName, err)
		}
	}

	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: TableName}
	conn.AddTable(table)

	nat := conn.AddChain(&nftables.Chain{
		Name:     redirectChain,
		Table:    table,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityNATDest,
	})
	filter := conn.AddChain(&nftables.Chain{
		Name:     rejectChain,
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityFilter,
	})

	// TCP: the sidecar's own dials, loopback and DNS stay direct.
	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: nat,
		Exprs: ruleExps(ownerUID(cfg.ExemptUID), &expr.Verdict{Kind: expr.VerdictReturn}),
	})
	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: nat,
		Exprs: ruleExps(outputInterface("lo"), &expr.Verdict{Kind: expr.VerdictReturn}),
	})
	// Client DNS is either steered to the policy-aware DNS proxy or left
	// untouched. The proxy's own upstream queries originate from ExemptUID
	// and were already returned above.
	if cfg.DNSPort > 0 {
		for _, proto := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
			conn.AddRule(&nftables.Rule{
				Table: table,
				Chain: nat,
				Exprs: ruleExps(
					l4Proto(proto),
					destinationPort(53),
					&expr.Immediate{
						Register: 1,
						Data:     binary.BigEndian.AppendUint16(nil, uint16(cfg.DNSPort)),
					},
					&expr.Redir{RegisterProtoMin: 1},
				),
			})
		}
	}
	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: nat,
		Exprs: ruleExps(
			l4Proto(unix.IPPROTO_TCP),
			destinationPort(53),
			&expr.Verdict{Kind: expr.VerdictReturn},
		),
	})
	// Every other outbound TCP connection is egress: capture it.
	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: nat,
		Exprs: ruleExps(
			l4Proto(unix.IPPROTO_TCP),
			&expr.Immediate{
				Register: 1,
				Data:     binary.BigEndian.AppendUint16(nil, uint16(cfg.Port)),
			},
			&expr.Redir{RegisterProtoMin: 1},
		),
	})

	// UDP: the sidecar's own sockets, loopback and DNS stay reachable.
	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: filter,
		Exprs: ruleExps(ownerUID(cfg.ExemptUID), &expr.Verdict{Kind: expr.VerdictReturn}),
	})
	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: filter,
		Exprs: ruleExps(outputInterface("lo"), &expr.Verdict{Kind: expr.VerdictReturn}),
	})
	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: filter,
		Exprs: ruleExps(
			l4Proto(unix.IPPROTO_UDP),
			destinationPort(53),
			&expr.Verdict{Kind: expr.VerdictReturn},
		),
	})
	if cfg.DNSPort > 0 {
		conn.AddRule(&nftables.Rule{
			Table: table,
			Chain: filter,
			Exprs: ruleExps(
				l4Proto(unix.IPPROTO_UDP),
				destinationPort(uint16(cfg.DNSPort)),
				&expr.Verdict{Kind: expr.VerdictReturn},
			),
		})
	}
	// Reject all other UDP (QUIC/HTTP3) so clients fall back to TCP. The inet
	// family needs the ICMPX rejection type, which the kernel maps to ICMP
	// port-unreachable for IPv4 and ICMPv6 for IPv6.
	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: filter,
		Exprs: ruleExps(
			l4Proto(unix.IPPROTO_UDP),
			&expr.Reject{
				Type: unix.NFT_REJECT_ICMPX_UNREACH,
				Code: unix.NFT_REJECT_ICMPX_PORT_UNREACH,
			},
		),
	})

	if err := conn.Flush(); err != nil {
		return fmt.Errorf("install %q nftables rules: %w", TableName, err)
	}
	return nil
}

// ruleExps concatenates the match expressions and terminal statement into a
// single rule expression list.
func ruleExps(parts ...any) []expr.Any {
	out := make([]expr.Any, 0, len(parts))
	for _, part := range parts {
		switch v := part.(type) {
		case []expr.Any:
			out = append(out, v...)
		case expr.Any:
			out = append(out, v)
		}
	}
	return out
}

// ownerUID matches packets whose sending socket is owned by uid.
func ownerUID(uid uint32) []expr.Any {
	data := make([]byte, 4)
	binary.NativeEndian.PutUint32(data, uid)
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeySKUID, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: data},
	}
}

// outputInterface matches packets leaving through the named interface.
func outputInterface(name string) []expr.Any {
	data := make([]byte, 16)
	copy(data, name)
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: data},
	}
}

// l4Proto matches the transport protocol of the packet.
func l4Proto(proto byte) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
	}
}

// destinationPort matches the destination port in the transport header.
func destinationPort(port uint16) []expr.Any {
	data := make([]byte, 2)
	binary.BigEndian.PutUint16(data, port)
	return []expr.Any{
		&expr.Payload{
			DestRegister: 1,
			Base:         expr.PayloadBaseTransportHeader,
			Offset:       2,
			Len:          2,
		},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: data},
	}
}
