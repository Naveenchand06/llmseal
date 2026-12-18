// Package llmseal embeds the red-team corpus into the binary.
package llmseal

import "embed"

// RedTeam holds testdata/redteam.
//
//go:embed testdata/redteam/*.yaml
var RedTeam embed.FS
