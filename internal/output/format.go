package output

import (
	"strings"

	"github.com/rezmoss/sbomlyze/internal/analysis"
)

// Format represents supported output formats
type Format string

const (
	FormatText     Format = "text"
	FormatJSON     Format = "json"
	FormatSARIF    Format = "sarif"
	FormatJUnit    Format = "junit"
	FormatMarkdown Format = "markdown"
	FormatPatch    Format = "patch"
	FormatHTML     Format = "html"
)

// metadataDetail: what changed for metadata drift ("" otherwise)
func metadataDetail(c analysis.ChangedComponent) string {
	if c.Drift == nil || c.Drift.Type != analysis.DriftTypeMetadata {
		return ""
	}
	return strings.Join(c.Changes, "; ")
}

const truncatedNotice = "Dep graph too large; transitive results may be partial"
