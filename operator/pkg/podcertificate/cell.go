// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package podcertificate

import "github.com/cilium/hive/cell"

var Cell = cell.Module(
	"pod-certificate-signer",
	"Signs Cilium PodCertificateRequests",
	cell.Invoke(register),
)
