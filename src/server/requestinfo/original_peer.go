package requestinfo

import (
	"context"
	"net/netip"

	shared "github.com/apimgr/casman/src/common/requestinfo"
)

func WithOriginalPeer(ctx context.Context, peer string) context.Context {
	return shared.WithOriginalPeer(ctx, peer)
}

func OriginalPeer(ctx context.Context) string {
	return shared.OriginalPeer(ctx)
}

func WithTrustedProxy(ctx context.Context, trusted bool) context.Context {
	return shared.WithTrustedProxy(ctx, trusted)
}

func HasTrustedProxyDecision(ctx context.Context) bool {
	return shared.HasTrustedProxyDecision(ctx)
}

func IsTrustedProxy(ctx context.Context) bool {
	return shared.IsTrustedProxy(ctx)
}

func WithClientIP(ctx context.Context, address netip.Addr) context.Context {
	return shared.WithClientIP(ctx, address)
}

func ClientIP(ctx context.Context) (netip.Addr, bool) {
	return shared.ClientIP(ctx)
}

func WithTorCircuitID(ctx context.Context, id string) context.Context {
	return shared.WithTorCircuitID(ctx, id)
}

func TorCircuitID(ctx context.Context) string {
	return shared.TorCircuitID(ctx)
}

// WithTorRequest marks a request accepted by the Tor hidden-service listener.
func WithTorRequest(ctx context.Context) context.Context {
	return shared.WithTorRequest(ctx)
}

// IsTorRequest reports whether a request came through the Tor listener.
func IsTorRequest(ctx context.Context) bool {
	return shared.IsTorRequest(ctx)
}

func WithGeoIPContentRestrictions(ctx context.Context, ids map[string]struct{}) context.Context {
	return shared.WithGeoIPContentRestrictions(ctx, ids)
}

func GeoIPContentRestrictions(ctx context.Context) map[string]struct{} {
	return shared.GeoIPContentRestrictions(ctx)
}
