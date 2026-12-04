package kw

import (
	"github.com/0siriz/keyweaver/internal/version"
	"github.com/spf13/cobra"
)

func NewCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "kw",
		Short:   "Keyweaver CLI",
		Version: version.String(),
		CompletionOptions: cobra.CompletionOptions{
			HiddenDefaultCmd: true,
		},
	}

	return cmd
}
