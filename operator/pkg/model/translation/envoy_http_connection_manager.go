// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package translation

import (
	"fmt"

	envoy_config_core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	ext_authzv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_authz/v3"
	grpcStatsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/grpc_stats/v3"
	grpcWebv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/grpc_web/v3"
	httpRouterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	httpConnectionManagerv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/pkg/envoy"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
)

type HttpConnectionManagerMutator func(*httpConnectionManagerv3.HttpConnectionManager) *httpConnectionManagerv3.HttpConnectionManager

func WithInternalAddressConfig(enableIpv4, enableIpv6 bool) HttpConnectionManagerMutator {
	return func(hcm *httpConnectionManagerv3.HttpConnectionManager) *httpConnectionManagerv3.HttpConnectionManager {
		hcm.InternalAddressConfig = &httpConnectionManagerv3.HttpConnectionManager_InternalAddressConfig{
			UnixSockets: false,
			CidrRanges:  envoy.GetInternalListenerCIDRs(enableIpv4, enableIpv6),
		}
		return hcm
	}
}

// httpConnectionManagerMutators returns a list of mutator functions for customizing the HTTP connection manager.
func (i *cecTranslator) httpConnectionManagerMutators() []HttpConnectionManagerMutator {
	return []HttpConnectionManagerMutator{
		WithInternalAddressConfig(i.Config.IPConfig.IPv4Enabled, i.Config.IPConfig.IPv6Enabled),
	}
}

// desiredHTTPConnectionManager returns a new HTTP connection manager filter with the given name and route.
func (i *cecTranslator) desiredHTTPConnectionManager(name, routeName string, extraMutators ...HttpConnectionManagerMutator) (ciliumv2.XDSResource, error) {
	connectionManager := &httpConnectionManagerv3.HttpConnectionManager{
		StatPrefix: name,
		RouteSpecifier: &httpConnectionManagerv3.HttpConnectionManager_Rds{
			Rds: &httpConnectionManagerv3.Rds{RouteConfigName: routeName},
		},
		UseRemoteAddress: &wrapperspb.BoolValue{Value: true},
		SkipXffAppend:    false,
		HttpFilters: []*httpConnectionManagerv3.HttpFilter{
			{
				Name: "envoy.filters.http.grpc_web",
				ConfigType: &httpConnectionManagerv3.HttpFilter_TypedConfig{
					TypedConfig: toAny(&grpcWebv3.GrpcWeb{}),
				},
			},
			{
				Name: "envoy.filters.http.grpc_stats",
				ConfigType: &httpConnectionManagerv3.HttpFilter_TypedConfig{
					TypedConfig: toAny(&grpcStatsv3.FilterConfig{
						EmitFilterState:     true,
						EnableUpstreamStats: true,
					}),
				},
			},
			{
				Name: "envoy.filters.http.router",
				ConfigType: &httpConnectionManagerv3.HttpFilter_TypedConfig{
					TypedConfig: toAny(&httpRouterv3.Router{}),
				},
			},
		},
		UpgradeConfigs: []*httpConnectionManagerv3.HttpConnectionManager_UpgradeConfig{
			{UpgradeType: "websocket"},
		},
		CommonHttpProtocolOptions: &envoy_config_core.HttpProtocolOptions{
			MaxStreamDuration: &durationpb.Duration{
				Seconds: 0,
			},
		},
	}

	// Apply mutation functions for customizing the connection manager.
	for _, fn := range i.httpConnectionManagerMutators() {
		connectionManager = fn(connectionManager)
	}
	for _, fn := range extraMutators {
		connectionManager = fn(connectionManager)
	}

	return toXdsResource(connectionManager, envoy.HttpConnectionManagerTypeURL)
}

// WithExternalAuth returns an HCM mutator that injects the ext_authz HTTP filter.
// The cluster name follows Cilium's namespaced convention: <cecNamespace>/<cecName>/<backendNs>:<backendName>:<backendPort>
func WithExternalAuth(extAuth *model.HTTPExternalAuth, cecNamespace, cecName string) HttpConnectionManagerMutator {
	return func(hcm *httpConnectionManagerv3.HttpConnectionManager) *httpConnectionManagerv3.HttpConnectionManager {
		if extAuth == nil || extAuth.Backend == nil {
			return hcm
		}

		clusterName := fmt.Sprintf("%s/%s/%s:%s:%s",
			cecNamespace, cecName,
			extAuth.Backend.Namespace, extAuth.Backend.Name, extAuth.Backend.Port.GetPort())

		var extAuthzConfig *ext_authzv3.ExtAuthz

		if extAuth.Protocol == "GRPC" {
			extAuthzConfig = &ext_authzv3.ExtAuthz{
				Services: &ext_authzv3.ExtAuthz_GrpcService{
					GrpcService: &envoy_config_core.GrpcService{
						TargetSpecifier: &envoy_config_core.GrpcService_EnvoyGrpc_{
							EnvoyGrpc: &envoy_config_core.GrpcService_EnvoyGrpc{
								ClusterName: clusterName,
							},
						},
						Timeout: &durationpb.Duration{Seconds: 5},
					},
				},
				TransportApiVersion: envoy_config_core.ApiVersion_V3,
				FailureModeAllow:    false,
			}
		} else {
			// HTTP mode
			httpService := &ext_authzv3.HttpService{
				ServerUri: &envoy_config_core.HttpUri{
					Uri: clusterName,
					HttpUpstreamType: &envoy_config_core.HttpUri_Cluster{
						Cluster: clusterName,
					},
					Timeout: &durationpb.Duration{Seconds: 5},
				},
			}
			if extAuth.HTTPPath != "" {
				httpService.PathPrefix = extAuth.HTTPPath
			}
			if len(extAuth.AllowedHeaders) > 0 {
				patterns := make([]*matcherv3.StringMatcher, 0, len(extAuth.AllowedHeaders))
				for _, h := range extAuth.AllowedHeaders {
					patterns = append(patterns, &matcherv3.StringMatcher{
						MatchPattern: &matcherv3.StringMatcher_Exact{Exact: h},
					})
				}
				httpService.AuthorizationRequest = &ext_authzv3.AuthorizationRequest{
					AllowedHeaders: &matcherv3.ListStringMatcher{Patterns: patterns},
				}
			}
			if len(extAuth.AllowedResponseHeaders) > 0 {
				patterns := make([]*matcherv3.StringMatcher, 0, len(extAuth.AllowedResponseHeaders))
				for _, h := range extAuth.AllowedResponseHeaders {
					patterns = append(patterns, &matcherv3.StringMatcher{
						MatchPattern: &matcherv3.StringMatcher_Exact{Exact: h},
					})
				}
				httpService.AuthorizationResponse = &ext_authzv3.AuthorizationResponse{
					AllowedUpstreamHeaders: &matcherv3.ListStringMatcher{Patterns: patterns},
				}
			}

			extAuthzConfig = &ext_authzv3.ExtAuthz{
				Services: &ext_authzv3.ExtAuthz_HttpService{
					HttpService: httpService,
				},
				TransportApiVersion: envoy_config_core.ApiVersion_V3,
				FailureModeAllow:    false,
			}
		}

		// Add request body forwarding if configured
		if extAuth.ForwardBodyMaxSize > 0 {
			extAuthzConfig.WithRequestBody = &ext_authzv3.BufferSettings{
				MaxRequestBytes:     uint32(extAuth.ForwardBodyMaxSize),
				AllowPartialMessage: true,
				PackAsBytes:         true,
			}
		}

		extAuthzFilter := &httpConnectionManagerv3.HttpFilter{
			Name: "envoy.filters.http.ext_authz",
			ConfigType: &httpConnectionManagerv3.HttpFilter_TypedConfig{
				TypedConfig: toAny(extAuthzConfig),
			},
		}

		// Insert ext_authz filter before the router filter (which must always be last)
		filters := hcm.HttpFilters
		hcm.HttpFilters = append(filters[:len(filters)-1], extAuthzFilter, filters[len(filters)-1])
		return hcm
	}
}
