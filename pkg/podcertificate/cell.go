// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package podcertificate

import (
	"github.com/cilium/hive/cell"
)

var Cell = cell.Module(
	"pod-certificate-requester",
	"Requests Cilium workload certificates with PodCertificateRequests",
	cell.Provide(NewRequester),
)
