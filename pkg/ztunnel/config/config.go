// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package config

import (
	"fmt"

	"github.com/spf13/pflag"
)

var DefaultConfig = Config{
	EnableZTunnel:                  false,
	EndpointEventChannelBufferSize: 1,
	CAType:                         CATypeInternal,
	TrustDomain:                    "cluster.local",
}

type CAType string

const (
	CATypeInternal       CAType = "internal"
	CATypeSpire          CAType = "spire"
	CATypePodCertificate CAType = "pod-certificate"
)

// Config is a shared config for all ZTunnel module's cells.
// Note: The operator reads EnableZTunnel directly from the ConfigMap,
// while the agent uses this Config struct for dependency injection.
type Config struct {
	EnableZTunnel                  bool
	EndpointEventChannelBufferSize int    `mapstructure:"ztunnel-endpoint-event-channel-buffer-size"`
	CAType                         CAType `mapstructure:"ztunnel-ca-type"`
	TrustDomain                    string `mapstructure:"ztunnel-trust-domain"`
}

func (c Config) Flags(flags *pflag.FlagSet) {
	flags.Bool("enable-ztunnel", false, "Use zTunnel as Cilium's encryption infrastructure")
	flags.Int("ztunnel-endpoint-event-channel-buffer-size", 1, "Buffer size for the ztunnel endpoint event channel")
	flags.MarkHidden("ztunnel-endpoint-event-channel-buffer-size")
	flags.String("ztunnel-ca-type", string(CATypeInternal),
		"CA backend used by ztunnel: 'spire', 'internal', or 'pod-certificate'")
	flags.String("ztunnel-trust-domain", "cluster.local", "SPIFFE trust domain used for ztunnel workload identities")
}

func (c Config) Validate() error {
	if c.EndpointEventChannelBufferSize < 0 {
		return fmt.Errorf("ztunnel-endpoint-event-channel-buffer-size must be non-negative, got %d", c.EndpointEventChannelBufferSize)
	}
	switch c.CAType {
	case CATypeInternal, CATypeSpire, CATypePodCertificate:
	default:
		return fmt.Errorf("unsupported ztunnel CA type %q", c.CAType)
	}
	if c.TrustDomain == "" {
		return fmt.Errorf("ztunnel trust domain must not be empty")
	}
	return nil
}
