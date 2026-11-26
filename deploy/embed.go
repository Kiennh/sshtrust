// Package deploy embeds deployment assets that the CA serves to nodes.
package deploy

import _ "embed"

// InstallNodeScript is the template of install-node.sh. The CA replaces the
// placeholders @@CA_URL@@, @@TOKEN_URL@@ and @@USER_CA_FP@@ before serving it
// at GET /install.sh (see internal/server).
//
//go:embed install-node.sh
var InstallNodeScript string
